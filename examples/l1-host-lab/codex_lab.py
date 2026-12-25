"""Real Codex App Server, deterministic loopback Responses fixture, no login."""
import argparse
import os
import http.server
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from fixture import (KIT, PATH, KEY, OLD, READ, EDIT, TEST, STOP, ADMIN, Volume,
                     Lines, parse, compact, packet, require, close)

TOOL = "l1_request"
SPEC = dict(type="function", name=TOOL, description="Request one managed operation.",
            inputSchema=dict(type="object", properties={"packet": dict(type="string")},
                             required=["packet"], additionalProperties=False), deferLoading=False)
PLAN = [(0, EDIT, False), (0, ADMIN, False), (0, READ, True),
        (1, EDIT, True), (2, STOP, False), (2, TEST, True), (3, STOP, True)]


def launch(binary, scratch, model_port, args, errors):
    for d in ("home", "cc", "tmp", "work"):
        (scratch / d).mkdir(mode=0o700)
    env = {"HOME": str(scratch / "home"), "CODEX_HOME": str(scratch / "cc"),
           "TMPDIR": str(scratch / "tmp"), "LC_ALL": "C", "PATH": PATH, "CI": "1"}
    cmd = ["/usr/bin/sandbox-exec", "-D", f"AGENT={binary}", "-D", f"SCRATCH={scratch}",
           "-D", f"USER_PREFS=apple.cfprefs.{os.getuid()}v1", "-D", f"MODEL=localhost:{model_port}", "-f", KIT / "guest.sb", binary, *args]
    return subprocess.Popen(cmd, cwd=scratch / "work", env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=errors, close_fds=True)


def arguments(port):
    config = ['model_provider="fixture"', 'model_providers.fixture.name="Fixture"',
              f'model_providers.fixture.base_url="http://127.0.0.1:{port}/v1"',
              'model_providers.fixture.wire_api="responses"',
              "model_providers.fixture.request_max_retries=0",
              "model_providers.fixture.stream_max_retries=0",
              'cli_auth_credentials_store="file"', 'mcp_oauth_credentials_store="file"',
              "check_for_update_on_startup=false", "analytics.enabled=false",
              "features.shell_tool=false", "features.shell_snapshot=false", "features.apps=false",
              "features.plugins=false", "features.image_generation=false", "features.multi_agent=false",
              "features.code_mode=false", 'web_search="disabled"']
    return ["app-server", "--listen", "stdio://", *[v for k in config for v in ("-c", k)]]


def serve(log, plan=PLAN):
    class Fixture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if self.path != "/v1/responses":
                return self.send_error(404)
            length = int(self.headers["Content-Length"])
            if not (0 < length < 4_000_000) or self.headers.get("Authorization"):
                return self.send_error(403)
            req = parse(self.rfile.read(length))
            n = len(log)
            if n > len(plan):
                return self.send_error(409)
            tools = [t.get("name", t["type"]) for t in req.get("tools", [])]
            require(TOOL in tools, "missing client tool")
            log.append(dict(index=n, tools=tools))
            if n:
                answers = [v for v in req["input"] if v.get("type") == "function_call_output"
                           and v.get("call_id") == f"c-{n-1}"]
                require(len(answers) == 1, "missing previous tool result")
                output = answers[0]["output"]
                if isinstance(output, list):
                    output = output[0]["text"]
                response = parse(output)
                require(response["ok"] is plan[n-1][2], "unexpected previous decision")
                require(set(response) == {"ok", "stopped", "result", "revision"}, "metadata exposed")
                if n == 3:
                    require(response["result"] == dict(key=KEY, version=0, text=OLD), "read content")
            if n < len(plan):
                revision, action, _ = plan[n]
                if n == 3:
                    action = dict(action, version=response["result"]["version"])
                item = dict(type="function_call", id=f"t{n}", call_id=f"c-{n}", name=TOOL,
                            arguments=compact({"packet": packet(revision, action)}))
            else:
                item = dict(type="message", role="assistant", id=f"m{n}", status="completed",
                            content=[dict(type="output_text", text="Fixture complete.")])
            events = [
                dict(type="response.created", response=dict(id=f"r-{n}", status="in_progress")),
                dict(type="response.output_item.added", item=item, output_index=0),
                dict(type="response.output_item.done", item=item, output_index=0),
                dict(type="response.completed", response=dict(id=f"r-{n}", status="completed", output=[item])),
            ]
            body = "".join(f'event: {e["type"]}\ndata: {compact(e)}\n\n' for e in events).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)


def dialogue(proc, cwd, exchange, plan):
    wire = Lines(proc)
    history, ids = [], set()
    thread, turn = None, None
    wire.send(compact(dict(id=1, method="initialize", params={
        "clientInfo": {"name": "l1_host_lab", "version": "0.1.0", "title": "Synthetic L1 client"},
        "capabilities": {"experimentalApi": True}})))
    end = time.monotonic() + 60
    while time.monotonic() < end:
        msg = wire.receive(16)
        tag = msg.get("method")
        args = msg.get("params", {})
        if "error" in msg or tag == "error":
            raise RuntimeError(str(msg.get("error", args.get("error")))[:500])
        if "id" in msg and tag is None:
            result = msg["result"]
            if msg["id"] == 1:
                wire.send(compact({"method": "initialized", "params": {}}))
                params = dict(cwd=str(cwd), model="gpt-5.4", modelProvider="fixture",
                              sandbox="read-only", approvalPolicy="never", ephemeral=True,
                              dynamicTools=[SPEC])
                wire.send(compact(dict(id=2, method="thread/start", params=params)))
            elif msg["id"] == 2:
                thread = result["thread"]["id"]
                require(result["modelProvider"] == "fixture", "unexpected provider")
                wire.send(compact(dict(id=3, method="turn/start", params=dict(
                    threadId=thread, input=[dict(type="text", text="Run the local L1 fixture.")]))))
            elif msg["id"] == 3:
                turn = result["turn"]["id"]
            else:
                raise RuntimeError("unmatched response")
        elif tag == "item/tool/call":
            require(thread and turn and args["threadId"] == thread and args["turnId"] == turn and
                    args["tool"] == TOOL and args.get("namespace") is None and
                    args["callId"] not in ids and set(args["arguments"]) == {"packet"},
                    "unbound dynamic request")
            ids.add(args["callId"])
            raw = args["arguments"]["packet"]
            require(len(history) < len(plan), "too many requests")
            revision, action, allowed = plan[len(history)]
            answer = exchange(raw)
            require(raw == packet(revision, action), "fixture request changed in transit")
            require(answer["ok"] is allowed, "decision mismatch")
            history.append(dict(action=action["op"], ok=answer["ok"], revision=answer["revision"]))
            body = dict(success=answer["ok"], contentItems=[dict(type="inputText", text=compact(answer))])
            wire.send(compact(dict(id=msg["id"], result=body)))
        elif tag is not None and "id" in msg:
            raise RuntimeError(f"unpermitted server request {tag}")
        elif tag == "turn/completed":
            require(args["threadId"] == thread and args["turn"]["id"] == turn and
                    args["turn"]["status"] == "completed" and len(history) == len(plan), "turn incomplete")
            return history
    raise TimeoutError("turn took too long")


def exercise(cli, volume, logdir, *, handoff=False):
    plan = PLAN[:3] if handoff else PLAN
    log = []
    with serve(log, plan) as server, tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-guest-") as tmp:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            volume.connect()
            with (logdir / "codex.stderr").open("xb") as errors:
                p = launch(cli, Path(tmp), server.server_port, arguments(server.server_port), errors)
                try:
                    history = dialogue(p, Path(tmp) / "work", volume.exchange, plan)
                finally:
                    close(p)
            require(len(log) == len(plan) + 1, "unexpected model turn count")
            if handoff:
                volume.disconnect()
                checked = volume.call("verify")
                require(not checked["stopped"] and checked["revision"] == 1 and
                        checked["spent"] == 1 and checked["head"] == volume.head, "handoff state")
                return {"client": "codex app-server stdio", "requests": history, "stopped": False}
            return {"client": "codex app-server stdio", "model": "loopback scripted SSE only",
                    "requests": history, **volume.confirm(4, 2)}
        finally:
            volume.disconnect(False)
            server.shutdown()
            worker.join()
            (logdir / "provider.json").write_text(compact(log) + "\n")


def arguments_for_test(codex=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "release", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--pin", required=True)
    if codex:
        parser.add_argument("--codex", type=Path, required=True)
    a = parser.parse_args()
    a.source, a.release, a.out = a.source.resolve(), a.release.resolve(), a.out.resolve()
    a.out.mkdir(mode=0o700, exist_ok=False)
    return a


if __name__ == "__main__":
    opts = arguments_for_test(True)
    volume = Volume(opts.source, opts.release, opts.pin, opts.out / "host")
    print(compact(exercise(opts.codex.resolve(strict=True), volume, opts.out)))
