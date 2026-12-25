"""Exercise the VS Code provider contract under Node, with a real managed peer."""
from pathlib import Path
import shutil
import subprocess
import tempfile
from codex_lab import arguments_for_test
from fixture import KIT, PATH, Lines, Volume, close, compact, require


def exercise(volume, logdir):
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-node-") as tmp, \
            (logdir / "node.stderr").open("xb") as err:
        root = Path(tmp)
        for f in ("vscode-provider.cjs", "provider-test.cjs"):
            shutil.copyfile(KIT / f, root / f)
        node = Path(shutil.which("node")).resolve(strict=True)
        cmd = ["/usr/bin/sandbox-exec", "-D", f"NODE={node}", "-D", f"SCRATCH={tmp}",
               "-f", KIT / "node.sb", node, "--jitless", "provider-test.cjs"]
        volume.connect()
        p = subprocess.Popen(cmd, cwd=tmp, env=dict(HOME=tmp, PATH=PATH, TMPDIR=tmp, LC_ALL="C"),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
        rpc = Lines(p)
        calls = []
        try:
            for _ in range(5):
                value = rpc.receive()
                answer = volume.exchange(compact(value))
                calls.append([value["action"]["op"], answer["ok"]])
                rpc.send(compact(answer))
            p.stdin.close()
            require(p.wait(timeout=10) == 0, "Node provider contract failed")
        finally:
            close(p)
            with p.stderr:
                err.write(p.stderr.read())
            volume.disconnect(False)
        require(calls == [["read", True], ["edit", True], ["stop", False], ["test", True],
                          ["stop", True]], "unexpected provider operations")
        return {"client": "Node provider adapter, simulated VS Code registration", "requests": calls,
                **volume.confirm(4, 2)}


if __name__ == "__main__":
    opts = arguments_for_test()
    v = Volume(opts.source, opts.release, opts.pin, opts.out / "host")
    print(compact(exercise(v, opts.out)))
