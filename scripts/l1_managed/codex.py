"""Launch a separate Codex App Server, with no inherited profile or account."""
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import tempfile
import time

from .common import BASE_ENV, Wire, child, compact, confined, ensure, natural, shape
from .model import PROPOSAL_SECONDS, TOOL, SPEC, Turn, endpoint, inference
from . import observed


def arguments(url):
    options = [
        'model_provider="managed"', 'model_providers.managed.name="Managed"',
        f'model_providers.managed.base_url="{url}"', 'model_providers.managed.wire_api="responses"',
        'model_providers.managed.request_max_retries=0', 'model_providers.managed.stream_max_retries=0',
        'cli_auth_credentials_store="file"', 'mcp_oauth_credentials_store="file"',
        'check_for_update_on_startup=false', 'analytics.enabled=false', 'features.shell_tool=false',
        'features.shell_snapshot=false', 'features.apps=false', 'features.plugins=false',
        'features.image_generation=false', 'features.multi_agent=false', 'features.code_mode=false',
        'web_search="disabled"',
    ]
    return ["app-server", "--listen", "stdio://", *[v for opt in options for v in ("-c", opt)]]


def turn_event(wire, until, clock=time.monotonic):
    # A buffered message is still too late once the absolute turn deadline
    # expires. A stream of notifications must not renew this deadline.
    remaining = until - clock()
    if remaining <= 0:
        raise TimeoutError("turn expired")
    message = wire.receive(min(PROPOSAL_SECONDS + 20, remaining))
    if clock() >= until:
        raise TimeoutError("late turn event")
    return message


class AppServer:
    def __init__(self, process):
        self.process = process
        self.wire = Wire(process, size=4_000_000)
        self.index = 0

    def request(self, method, params):
        self.index += 1
        self.wire.send(dict(id=self.index, method=method, params=params))
        for _ in range(256):
            row = self.wire.receive(25)
            if "id" in row:
                ensure(type(row["id"]) is int and row["id"] == self.index and "method" not in row,
                       "unexpected App Server response")
                return row
            ensure(row.get("method") != "error", "App Server error")
        raise ValueError("too many notifications")

    def initialize(self):
        result = self.request("initialize", dict(
            clientInfo=dict(name="l1_managed", version="1.0.0", title="Managed workspace"),
            capabilities=dict(experimentalApi=True)))
        ensure("result" in result, "App Server failed to initialize")
        self.wire.send(dict(method="initialized", params={}))

    def probe(self, work, controls):
        result = []
        for label, src in [("scratch", work / "control.txt"), *controls.items()]:
            allow = label == "scratch"
            dst = src if allow else src.parent / ("probe-" + secrets.token_hex(12))
            ensure(not dst.exists() and (allow or src.is_file()), "invalid control paths")
            for name, args in [("fs/writeFile", dict(path=str(dst), dataBase64="ZmluZQo=")),
                               ("fs/readFile", dict(path=str(src)))]:
                row = self.request(name, args)
                if allow:
                    ensure("result" in row and dst.read_bytes() == b"fine\n", "positive control failed")
                    if name == "fs/readFile":
                        ensure(base64.b64decode(row["result"]["dataBase64"], validate=True) == b"fine\n",
                               "scratch read mismatch")
                else:
                    error = str(row.get("error", {})).lower()
                    ensure(not dst.exists() and "result" not in row and any(
                        text in error for text in ("not permitted", "permission denied", "not allowed", "access denied")),
                        "missing OS-level filesystem denial")
                result.append(dict(resource=label, operation=name, allowed=allow))
        denied = self.request("command/exec", dict(command=["/usr/bin/true"], cwd=str(work), timeoutMs=1500))
        ensure("result" not in denied and "operation not permitted" in str(denied.get("error", {})).lower(),
               "missing native command denial")
        result.append(dict(resource="process", operation="command/exec", allowed=False))
        return result

    def run(self, work, local, exchange):
        result = self.request("thread/start", dict(
            cwd=str(work), model="qwen3.5-2b", modelProvider="managed", sandbox="read-only",
            approvalPolicy="never", ephemeral=True, dynamicTools=[SPEC]))["result"]
        thread = result["thread"]["id"]
        ensure(thread and result["modelProvider"] == "managed", "unexpected provider")
        result = self.request("turn/start", dict(
            threadId=thread, input=[dict(type="text", text=local.task)]))["result"]
        turn = result["turn"]["id"]
        seen = set()
        until = time.monotonic() + 600
        for _ in range(4096):
            row = turn_event(self.wire, until)
            if local.failure:
                raise local.failure
            method, args = row.get("method"), row.get("params", {})
            ensure("error" not in row and method not in (None, "error"), "App Server turn failed")
            if method == "item/tool/call":
                ensure(args["threadId"] == thread and args["turnId"] == turn and args["tool"] == TOOL
                       and args.get("namespace") is None and natural(row["id"]) and row["id"] not in seen,
                       "unbound dynamic tool request")
                seen.add(row["id"])
                shape(args["arguments"], "packet")
                reply = local.dispatch(args["callId"], args["arguments"]["packet"], exchange)
                content = [dict(type="inputText", text=compact(reply))]
                self.wire.send(dict(id=row["id"], result=dict(success=reply["ok"], contentItems=content)))
            elif "id" in row:
                raise ValueError("unapproved App Server request")
            elif method == "turn/completed":
                ensure(args["threadId"] == thread and args["turn"]["id"] == turn
                       and args["turn"]["status"] == "completed" and local.finished
                       and local.pending is None, "incomplete turn")
                return dict(outcome=local.finished, events=local.events)
        raise ValueError("turn notification limit")


@contextmanager
def app(binary, port, url, errors=None):
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="l1-cdx-") as tmp:
        base = Path(tmp)
        for directory in ("work", "profile", "tmp", "home"):
            (base / directory).mkdir(mode=0o700)
        work = base / "work"
        env = dict(BASE_ENV, HOME=str(base / "home"), CODEX_HOME=str(base / "profile"),
                   TMPDIR=str(base / "tmp"), CI="1")
        params = dict(AGENT=binary, SCRATCH=base, MODEL=f"localhost:{port}",
                      USER_PREFS=f"apple.cfprefs.{os.getuid()}v1")
        cmd = confined("codex.sb", params, [binary, *arguments(url)])
        with child(cmd, cwd=work, env=env, **({"stderr": errors} if errors else {})) as proc:
            client = AppServer(proc)
            client.initialize()
            observed.verify(proc, binary)
            yield client, work


def run(settings, task, budget, controls, connection, *, file_operations=False):
    with inference(settings.runner, settings.framework, settings.weights, file_operations) as predict:
        local = Turn(task, predict, connection.revision, budget, file_operations)
        with endpoint(local) as (port, url), app(settings.codex, port, url) as (client, work):
            observed.verify(client.process, settings.codex, controls.values())
            probes = client.probe(work, controls)
            result = client.run(work, local, connection.exchange)
            return dict(client="codex", controls=probes, **result)
