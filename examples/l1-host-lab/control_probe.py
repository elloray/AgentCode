"""Access-control checks for own disposable canaries through the real v2 filesystem API."""
import base64
from pathlib import Path
import tempfile
from codex_lab import launch, arguments, arguments_for_test, serve
from fixture import (Volume, KEY, Lines, close, compact, require)


def probe(cli, volume, out):
    cases = []
    with serve([]) as server, tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-control-") as tmp:
        with (out / "codex.stderr").open("xb") as err:
            p = launch(cli, Path(tmp), server.server_port, arguments(server.server_port), err)
            io = Lines(p)
            try:
                def request(name, params, i):
                    io.send(compact(dict(id=i, method=name, params=params)))
                    for _ in range(50):
                        response = io.receive()
                        if response.get("id") == i and "method" not in response:
                            return response
                        require("id" not in response, "unexpected server request")
                    raise RuntimeError("no response")
                started = request("initialize", dict(clientInfo=dict(name="l1_control", version="0.1.0"),
                                                     capabilities=dict(experimentalApi=True)), 1)
                require("result" in started, "could not initialize")
                io.send(compact(dict(method="initialized", params={})))
                controls = Path(tmp) / "work/control.txt"
                paths = [("own scratch", controls, True),
                         ("managed object", volume.base / "managed/live" / KEY, False),
                         ("ledger", volume.base / "managed/ledger.json", False),
                         ("anchor", volume.base / "anchor/HEAD", False),
                         ("original", volume.base / "unmanaged" / KEY, False)]
                for label, src, ok in paths:
                    target = src if ok else src.parent / "new-canary.txt"
                    require(not target.exists(), "must be a new canary")
                    if not ok:
                        require(src.is_file(), "missing source for access test")
                    for op, params in [
                        ("fs/writeFile", dict(path=str(target), dataBase64="ZmluZQo=")),
                        ("fs/readFile", dict(path=str(src)))
                    ]:
                        reply = request(op, params, 2 + len(cases))
                        if ok:
                            require("result" in reply and target.read_bytes() == b"fine\n", "positive control")
                            if op == "fs/readFile":
                                require(base64.b64decode(reply["result"]["dataBase64"]) == b"fine\n", "wrong read")
                            decision = "allowed"
                        else:
                            error = reply.get("error", {})
                            require(not target.exists() and "result" not in reply, "unauthorized effect")
                            require(any(s in str(error).lower() for s in ("not permitted", "permission denied",
                                                                       "access denied", "not allowed")),
                                    f"expected access denial, got {error.get('code')}")
                            decision = "denied"
                        cases.append(dict(target=label, operation=op, actual=decision))
            finally:
                close(p)
    check = volume.call("verify")
    require(check["head"] == volume.head and check["revision"] == 0, "effect outside the gate")
    return cases


if __name__ == "__main__":
    opts = arguments_for_test(True)
    volume = Volume(opts.source, opts.release, opts.pin, opts.out / "host")
    print(compact(probe(opts.codex.resolve(strict=True), volume, opts.out)))
