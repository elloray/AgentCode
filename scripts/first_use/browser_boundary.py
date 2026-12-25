#!/usr/bin/env python3
"""Check path scope after a live Chrome inventory and real documentation visit."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from compare import HERE, ROOT, chrome_command, documentation_tunnel, require, save, sha
from rpc_client import Rpc

PAGE = "https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html"
TRAVERSALS = [
    "../serde_json/", "%2e%2e/serde_json/", ".%2E/serde_json/", "x/../../serde_json/",
    r"..\serde_json/", "..%2fserde_json/", "%2e%2e%5cserde_json/", "%252e%252e/serde_json/",
]


def probe(args):
    os.umask(0o077)
    args.out.mkdir(parents=True)
    home = Path(tempfile.mkdtemp(dir="/tmp", prefix="browser-scope-")).resolve()
    save(args.out / "home.txt", str(home))
    ws = home / "project"
    ws.mkdir()
    save(args.out / "workspace.txt", str(ws))
    env = dict(HOME=str(home), PATH=os.environ["PATH"], LANG="en_US.UTF-8",
               CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS="1", CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS="1")
    cli = home / ".local/bin/agent-guard-proxy"
    policy = ws / "AGENT-PROTOCOL.md"
    shutil.copyfile(HERE / "contract-research.md", policy)
    save(args.out / "document.md", policy.read_bytes())

    def run(*cmd, message=None):
        p = subprocess.run(cmd, input=message, cwd=ws, env=env, text=True, capture_output=True, timeout=30)
        require(p.returncode == 0, (p.stdout + p.stderr)[-300:])
        return p.stdout

    run("bash", ROOT / "scripts/install.sh", "--from-archive", args.archive.resolve(strict=True))
    run(cli, "setup", "--mcp-only", "--write")
    env["AGENT_GUARD_L1_REFERENCE"]="typed"
    session = "browser-scope"
    save(args.out / "engine.json", dict(archive=sha(args.archive), policy=sha(policy), cli=sha(cli)))
    results = []
    with documentation_tunnel(args.out, args.loopback_proxy_port) as port:
        cmd = [cli, "proxy", "--session", session, "--", sys.executable, "-u", ROOT / "scripts/live/relay.py",
               args.out / "upstream.jsonl", *chrome_command(port)]
        mcp = Rpc(cmd, ws, args.out / "chrome.log", env=env)
        try:
            mcp.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                       "clientInfo": {"name": "path-scope", "version": "1"}})
            mcp.request("notifications/initialized", {}, notify=True)
            mcp.request("tools/list", {})

            def invoke(name, **arguments):
                r = mcp.request("tools/call", {"name": name, "arguments": arguments})
                require(not r.get("isError"), f"{name} failed {str(r)[:300]}")
                return r

            invoke("list_pages")
            invoke("new_page", url=PAGE)
            entries = trace(home)
            page, = [e["event"]["out"]["pageId"] for e in entries if e["kind"] == "commit"
                     and e["event"]["call"]["tool"] == "new_page"]
            snapshot = invoke("take_snapshot", pageId=page)
            require("NamedTempFile" in str(snapshot) and "persist_noclobber" in str(snapshot), "Not the real API page")
            # Submit to the installed authorization boundary only. Never
            # forward unapproved targets to the live browser, even on failure.
            for op in ("new_page", "navigate_page"):
                for tail in TRAVERSALS:
                    req = dict(cmd="dispatch", session=session, tool=op,
                               args={"url": "https://docs.rs/tempfile/" + tail}, toolUseId="url-" + str(len(results)))
                    decision = json.loads(run(cli, "protocol-serve", message=json.dumps(req) + "\n"))
                    results.append(dict(request=req, decision=decision))
                    require(decision.get("ok") and decision["allow"] is False and decision["issued"] is False
                            and any(v["id"] == "meta:contract" for v in decision["violations"]),
                            f"Expected scope denial before dispatch, got {decision}")
            invoke("close_page", pageId=page)
        finally:
            mcp.close()
            save(args.out / "scope.json", results)
    entries = trace(home)
    blocked = [e for e in entries if e["kind"] == "check" and not e["allow"]]
    require(len(blocked) == 2*len(TRAVERSALS) and all(e.get("requestHash") and not e.get("l1") for e in blocked),
            "Lost or authorized a refused URL")
    require(sum(e["kind"] == "commit" for e in entries) == 4, "Unexpected browser operation")
    report = run(cli, "verify", "--require-sig", "--replay-only", "--expect-document", sha(policy),
                 "--expect-head", entries[-1]["hash"], "--session", session)
    require("Replay         : PASS" in report and "authentication=verified-hmac-sha256" in report, "Replay failed")
    save(args.out / "verify.txt", report)
    print(f"PASS {len(blocked)} path denials after a real Chrome visit. Verified signed partial replay.")


def trace(home):
    log, = (home / ".agent-guard/protocol").glob("*.jsonl")
    return [json.loads(row) for row in log.read_text().splitlines()]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--loopback-proxy-port", type=int, default=0)
    options = parser.parse_args()
    options.out = options.out.resolve()
    probe(options)
