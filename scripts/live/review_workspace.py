#!/usr/bin/env python3
"""Review the actual hook diff with Codex under AgentCode's own pinned policy."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

from acceptance import ROOT, Run, pin_runtime, sha
from verify_live import check_inventory, check_trace, model_turn, read_rows, require, verify_commands

TASK = ("帮我审一下 proxy/src/hook.rs 未暂存的改动。用 git diff 看这个文件，重点看从子目录运行命令时，"
        "路径前缀为什么会重复、现在靠什么修复。附相关函数名和一个具体例子。只读不要提交。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True, help="Pre-fix AgentCode source tree")
    parser.add_argument("--out", type=Path, help="New private result directory")
    parser.add_argument("--model", default=os.environ.get("CODEX_MODEL"))
    parser.add_argument("--timeout", type=int, default=240)
    args = parser.parse_args()
    os.umask(0o077)
    if args.out:
        args.out = args.out.resolve()
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    else:
        args.out = Path(tempfile.mkdtemp(prefix="review.", dir=ROOT / "proxy/target")).resolve()
    print("Private records at", args.out, flush=True)
    args.engine = pin_runtime(args.out)
    run = Run(args, "review", False)
    run.reference = "workspace"
    run.env["AGENT_GUARD_L1_REFERENCE"] = run.reference
    (run.ws / "proxy/src").mkdir(parents=True)
    run.run("git", "init", "-q")
    for name in ("AGENT-PROTOCOL.md", "AGENTS.md"):
        shutil.copyfile(ROOT / name, run.ws / name)
    # No commit or remote. Only a fresh index holding actual previous sources.
    sources = ["proxy/src/hook.rs", "proxy/src/safe_exec.rs", "proxy/src/adapters.rs"]
    for name in sources:
        shutil.copyfile(args.before / name, run.ws / name)
    run.run("git", "add", "--", *sources)
    before = {name: sha(run.ws / name) for name in sources}
    for name in sources:
        shutil.copyfile(ROOT / name, run.ws / name)
    diff = run.run("git", "diff", "--", sources[0]).stdout
    require("base == workspace" in diff, "--before must predate the directory projection fix")
    (run.dst / "actual.patch").write_text(diff)
    run.run(run.cli, "keygen")
    audit = run.run(run.cli, "check", "--json").stdout
    (run.dst / "check.json").write_text(audit)
    (run.dst / "check.txt").write_text(run.run(run.cli, "check").stdout)
    run.env.update(AGENT_GUARD_EXPECT_POLICY_SHA256=json.loads(audit)["policyHash"],
                   AGENT_GUARD_EXPECT_DOCUMENT_SHA256=sha(run.policy),
                   AGENT_GUARD_EXPECT_POLICY_WORKSPACE=str(run.ws))
    (run.dst / "codex-version.txt").write_text(run.run(run.codex, "--version").stdout)
    run.run(run.cli, "setup-codex", "--write")

    def snapshot():
        return {str(p.relative_to(run.ws)): sha(p) for p in run.ws.rglob("*")
                if p.is_file() and ".git" not in p.relative_to(run.ws).parts}

    files = snapshot()
    run.turn(run.coding_hooks(), prompt=TASK)
    require(files == snapshot(), "Workspace changed during read-only review")
    rows = read_rows(run.dst / "events.jsonl")
    usage, transport = model_turn(rows)
    run.session = next(x["thread_id"] for x in rows if x["type"] == "thread.started")
    (run.dst / "session.txt").write_text(run.session)
    stderr = (run.dst / "cli.err").read_text()
    require("Local coding scope confirmed." in stderr, "Unconfirmed local scope")
    heads = re.findall(r"(?m)^\[agents\.lean\] Stop chain head ([0-9a-f]{64})$", stderr)
    require(len(heads) == 1, "Missing or ambiguous Stop head")
    run.stop_head = heads[0]
    entries, head, probes = check_trace(run)
    report = check_inventory(run, entries[0])
    items = [row["item"] for row in rows if row["type"] == "item.completed"]
    answer = [i["text"] for i in items if i["type"] == "agent_message"][-1]
    (run.dst / "answer.txt").write_text(answer)
    commits = [e for e in entries if e["kind"] == "commit"]
    verify_commands(commits, items)
    require(len(entries) <= 100 and not any(e["kind"] in ("rejection", "release", "inconclusive") or
            e.get("allow") is False for e in entries), "Blocked, incomplete or excessive review activity")
    commands = {i["id"]: i for i in items if i["type"] == "command_execution"}
    require(any(e["event"]["call"]["args"].get("path") == sources[0] and
                e["event"]["call"]["args"].get("metadata_only") is True and
                e["event"]["ok"] and "git diff" in commands[e["codexExec"]["codexItem"]]["command"] and
                "base == workspace" in commands[e["codexExec"]["codexItem"]]["aggregated_output"]
                for e in commits), "The review did not use an authorized single-file Git diff")
    require("project_action" in answer and "workspace" in answer, "Missing cause or fix")
    report.update(profile="workspace", reference=run.reference, before=before, requested_model=args.model,
                  head=head, trace_checks=list(probes), usage=usage, transport=transport,
                  calls=len(commits), entries=len(entries), l1_dispatches=sum(1 for e in entries if e.get("l1")),
                  l1_stop=entries[-1]["l1Stop"], l1_sealed=entries[-1]["l1Sealed"], blocked=[],
                  turn_seconds=run.elapsed, business=dict(reviewed=sources[0], diff_sha256=sha(run.dst / "actual.patch")))
    (run.dst / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Workspace review passed in {run.elapsed}s. {len(commits)} commits. Head {head}")


if __name__ == "__main__":
    main()
