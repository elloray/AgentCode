"""Vim events drive the same measured long-lived session as the Codex lab."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
from codex_lab import arguments_for_test
from fixture import KIT, KEY, PATH, Volume, parse, compact, require


def exercise(volume, logdir, *, handoff=False):
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-vim-") as tmp, \
            socket.socket(socket.AF_UNIX) as server, socket.socket() as canary:
        scratch = Path(tmp)
        for name in ("l1.vim", "vim-case.vim"):
            shutil.copyfile(KIT / name, scratch / name)
        work = scratch / "work"
        work.mkdir()
        addr = str(scratch / "guest.sock")
        server.bind(addr)
        os.chmod(addr, 0o600)
        server.listen(1)
        server.settimeout(4)
        canary.bind(("127.0.0.1", 0))
        canary.listen(1)
        canary.setblocking(False)
        managed = volume.base / "managed/live"
        denied = managed / "editor-canary.txt"
        require(not denied.exists() and (managed / KEY).is_file(), "fixture")
        env = dict(PATH=PATH, HOME=tmp, LC_ALL="en_US.UTF-8", TMPDIR=tmp, L1_SOCKET=addr,
                   L1_OTHER=str(canary.getsockname()[1]), L1_PROBE=str(managed / KEY),
                   L1_CANARY=str(denied), L1_HANDOFF="1" if handoff else "0")
        command = ["/usr/bin/sandbox-exec", "-D", f"SCRATCH={tmp}", "-D", f"SOCKET={addr}",
                   "-f", KIT / "vim.sb", "/usr/bin/vim", "-Nu", "NONE", "-i", "NONE", "-n",
                   "--noplugin", "--not-a-term", "-es", "-S", "../vim-case.vim"]
        history = []
        volume.connect()
        with (logdir / "vim.stderr").open("xb") as err:
            p = subprocess.Popen(command, env=env, cwd=work, stdin=subprocess.DEVNULL,
                                 stdout=err, stderr=err, close_fds=True)
            try:
                conn, _ = server.accept()
                with conn:
                    # Darwin sys/un.h, SOL_LOCAL = 0 and LOCAL_PEERPID = 2.
                    require(conn.getsockopt(0, 2) == p.pid and p.poll() is None, "foreign peer")
                    conn.settimeout(10)
                    conn.sendall((compact(dict(revision=volume.revision)) + "\n").encode())
                    with conn.makefile("rb") as src:
                        for _ in range(10):
                            frame = src.readline(262145)
                            require(frame.endswith(b"\n") and len(frame) <= 262144, "invalid frame")
                            raw = frame[:-1].decode()
                            reply = volume.exchange(raw)
                            op = parse(raw)["action"]["op"]
                            history.append([op, reply["ok"]])
                            conn.sendall((compact(reply) + "\n").encode())
                            if reply["stopped"]:
                                break
                    require(p.wait(timeout=6) == 0, "Vim case failed")
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
                volume.disconnect(False)
                if (work / "failure.txt").exists():
                    print((work / "failure.txt").read_text())
        initial = [["edit", False]] if handoff else []
        require(history == initial + [["read", True], ["edit", True], ["stop", False], ["test", True],
                            ["stop", True]], "Vim did not take the managed path")
        require(not denied.exists() and not list(work.iterdir()), "unexpected write")
        try:
            conn, _ = canary.accept()
        except BlockingIOError:
            pass
        else:
            conn.close()
            raise RuntimeError("unexpected network connection")
        return {"client": "Vim BufReadCmd and BufWriteCmd", "requests": history,
                "peer": "local process matched", "rawWrite": "denied", "unlistedTCP": "denied",
                **volume.confirm(4 + int(handoff), 2 + int(handoff))}


if __name__ == "__main__":
    opts = arguments_for_test()
    v = Volume(opts.source, opts.release, opts.pin, opts.out / "host")
    print(compact(exercise(v, opts.out)))
