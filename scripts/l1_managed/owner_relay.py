"""Untrusted Codex protocol adapter. No installation, supervisor or storage imports."""
import json
import os
from pathlib import Path
import socket
import stat
import sys
from types import SimpleNamespace


def main():
    sys.path.insert(0, str(Path(__file__).parent))
    from isolated.common import Wire, ensure, parse
    from isolated.codex import AppServer
    from isolated.model import Turn, endpoint, proposal

    config = json.load(sys.stdin)
    fd = config["fds"]
    ensure(len(fd) == len(set(fd)) == 5 and all(type(n) is int and n > 2 for n in fd)
           and all(stat.S_ISFIFO(os.fstat(n).st_mode) for n in fd[:4])
           and stat.S_ISSOCK(os.fstat(fd[4]).st_mode), "unexpected relay descriptors")

    def pipes(write, read):
        return SimpleNamespace(stdin=os.fdopen(write, "wb", buffering=0),
                               stdout=os.fdopen(read, "rb", buffering=0))

    inference = pipes(*fd[:2])
    app = pipes(*fd[2:4])
    server = socket.socket(fileno=fd[4])
    ensure(server.family == socket.AF_INET and server.type == socket.SOCK_STREAM
           and server.getsockname() == ("127.0.0.1", config["port"]), "unexpected loopback endpoint")
    model = Wire(inference)
    client = AppServer(app)

    def predict(data):
        return proposal(model, data, config["extended"])

    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(120)
        channel.connect(config["socket"])
        with channel.makefile("rb") as stream:
            def receive():
                body = stream.readline(262145)
                ensure(body.endswith(b"\n") and len(body) <= 262144, "incomplete owner reply")
                return parse(body)

            def exchange(packet):
                channel.sendall(packet.encode() + b"\n")
                return receive()

            ready = receive()
            ensure(ready["event"] == "ready" and model.line(60) == b"ready", "missing endpoint")
            local = Turn(config["task"], predict, ready["revision"], config["limit"], config["extended"])
            with endpoint(local, listener=server, token=config["token"]):
                client.initialize()
                result = client.run(Path(config["work"]), local, exchange)
                # Independent diagnostics only. Never parsed as authority by the owner.
                result["transport"] = "codex-app-server"
                print(json.dumps(result, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except TimeoutError:
        # Data-free, untrusted diagnostics only. No action may follow.
        print('{"fault":"deadline"}', flush=True)
        raise SystemExit(2)
    except (ValueError, KeyError, TypeError, RecursionError, EOFError, OSError):
        print('{"fault":"disconnected"}', flush=True)
        raise SystemExit(2)
