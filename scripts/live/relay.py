"""Forward the real MCP byte stream unchanged and count upstream tool calls."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading
import time


def argument_digest(args):
    encoded = json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def relay(log, argv):
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    pending = {}

    def record(data):
        with log.open("a") as f:
            print(json.dumps(data), file=f)

    def downstream():
        for line in child.stdout:
            response = json.loads(line)
            trace = pending.pop(response.get("id"), None)
            if trace:
                name, start = trace
                record(dict(completed=name, elapsed_ms=round((time.monotonic() - start) * 1000, 3),
                            ok="error" not in response and not response.get("result", {}).get("isError")))
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()

    worker = threading.Thread(target=downstream, daemon=True)
    worker.start()
    try:
        for line in sys.stdin.buffer:
            packet = json.loads(line)
            if packet.get("method") == "tools/call":
                name = packet["params"]["name"]
                record(dict(dispatched=name, args_sha256=argument_digest(packet["params"].get("arguments", {}))))
                pending[packet["id"]] = (name, time.monotonic())
            child.stdin.write(line)
            child.stdin.flush()
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=8)
        except subprocess.TimeoutExpired:
            child.terminate()
            child.wait(timeout=5)
        worker.join(timeout=3)
    return child.returncode


if __name__ == "__main__":
    sys.exit(relay(Path(sys.argv[1]), sys.argv[2:]))
