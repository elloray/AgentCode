#!/usr/bin/env python3
"""
Agents.lean Differential Fuzzer (`scripts/fuzz_differential.py`).

Empirically fuzzes the compiled Lean 4 kernel (`agent-guard-kernel`) and Rust proxy
(`agent-guard-proxy`) across TWO differential axes (10,000+ randomized evaluations):

1. **Kernel FastState vs Full-History Spec Differential Fuzz (10,000 checks)**:
   Generates randomized multi-rule policies mixing ALL 5 universal rule primitives
   (`requireSince` with bind/invalidation/consumeOnce/TTL, `forbidAfter`, `workflow`,
   `limit` with total/distinctBy/consecutiveSame/sumOf, and compound `deny`), plus
   randomized failed events (`ok=false`), negative/missing numeric amounts, timestamp
   jumps/rollbacks, and concurrent `pendingCalls` — asserting 100.0% bit-for-bit
   agreement (`allow`, `violations`, `stateSummary`) between O(1) `protocolEvalFast`
   and full-history `protocolCheck`!

2. **End-to-End Rust Proxy + Snapshot + Offline Replay Fuzz (25 randomized sessions)**:
   Drives `agent-guard-proxy protocol-serve` with randomized interleaved `preCheck`,
   `postCommit`, `releasePending`, `hostSignal`, TTL jumps, and concurrent reservations,
   then runs `agent-guard-proxy verify` offline replay on every session.

Usage:
    python3 scripts/fuzz_differential.py --policies 200 --steps 50 --sessions 25 --seed 2026
"""

from __future__ import annotations

import argparse
import json
import pathlib
import random
import subprocess
import sys
import os
import tempfile
import time
from typing import Any, Dict, List

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY_BIN = str(REPO_ROOT / "proxy/target/release/agent-guard-proxy")
KERNEL_BIN = str(REPO_ROOT / "kernel/.lake/build/bin/agent-guard-kernel")

TOOLS = ["Read", "Edit", "new_page", "navigate_page", "close_page", "create_draft", "send_email", "spend", "deploy", "WebFetch"]
HOST_SIGNALS = ["$host:approve", "$host:test_pass", "$host:declassify", "$host:reset_loop", "$host:reset_budget", "$host:phase"]
PATHS = ["src/a.rs", "src/b.rs", "src/c.rs", ".env", "docs/spec.md"]
DRAFTS = ["d1", "d2", "d3"]


def rand_rule(rng: random.Random, idx: int) -> Dict[str, Any]:
    kind = rng.choice(["requireSince", "forbidAfter", "workflow", "limit", "deny"])
    rid = f"fuzz-r{idx}-{kind}"

    if kind == "requireSince":
        use_bind = rng.choice([True, False])
        consume_once = rng.choice([True, False])
        use_ttl = rng.choice([True, False])
        use_inv = rng.choice([True, False])
        ttl_val = rng.choice([10, 60, 300]) if use_ttl else None

        if use_bind:
            pair = rng.choice([
                (["Edit"], ["Read"], {"earlierField": {"from": "arg", "key": "path"}, "targetArg": "path", "invalidateField": {"from": "arg", "key": "path"} if rng.choice([True, False]) else None}, ["close_page"]),
                (["navigate_page"], ["new_page"], {"earlierField": {"from": "out", "key": "pageId"}, "targetArg": "pageId", "invalidateField": {"from": "arg", "key": "pageId"}}, ["close_page"]),
                (["send_email"], ["create_draft"], {"earlierField": {"from": "out", "key": "draftId"}, "targetArg": "draftId", "invalidateField": None}, ["$host:reset_loop"]),
            ])
            target_tools, need_tools, bind_obj, inv_tools = pair
            return {
                "id": rid,
                "kind": "requireSince",
                "target": {"tools": target_tools, "pred": {"kind": "tt"}, "requireOk": True},
                "need": {"tools": need_tools, "pred": {"kind": "tt"}, "requireOk": True},
                "bind": bind_obj,
                "invalidatedBy": {"tools": inv_tools, "pred": {"kind": "tt"}, "requireOk": True} if use_inv else None,
                "consumeOnce": consume_once,
                "validForSecs": ttl_val,
            }
        else:
            return {
                "id": rid,
                "kind": "requireSince",
                "target": {"tools": [rng.choice(["deploy", "spend", "Edit"])], "pred": {"kind": "tt"}, "requireOk": True},
                "need": {"tools": [rng.choice(["$host:approve", "$host:test_pass", "Read"])], "pred": {"kind": "tt"}, "requireOk": True},
                "bind": None,
                "invalidatedBy": {"tools": ["Edit"], "pred": {"kind": "tt"}, "requireOk": True} if use_inv else None,
                "consumeOnce": consume_once,
                "validForSecs": ttl_val,
            }

    if kind == "forbidAfter":
        return {
            "id": rid,
            "kind": "forbidAfter",
            "trigger": {"tools": ["Read"], "pred": {"kind": "atom", "atom": {"op": "endsWith", "field": {"from": "arg", "key": "path"}, "val": ".env"}}, "requireOk": True},
            "forbidden": {"tools": ["WebFetch", "send_email"], "pred": {"kind": "tt"}, "requireOk": True},
            "clearedBy": {"tools": ["$host:declassify"], "pred": {"kind": "tt"}, "requireOk": True} if rng.choice([True, False]) else None,
        }

    if kind == "workflow":
        return {
            "id": rid,
            "kind": "workflow",
            "initial": "explore",
            "transitions": [
                {"fromState": "explore", "toState": "implement", "onEvent": {"tools": ["$host:phase"], "pred": {"kind": "atom", "atom": {"op": "eq", "field": {"from": "arg", "key": "phase"}, "val": "implement"}}, "requireOk": True}},
                {"fromState": "*", "toState": "explore", "onEvent": {"tools": ["$host:phase"], "pred": {"kind": "atom", "atom": {"op": "eq", "field": {"from": "arg", "key": "phase"}, "val": "explore"}}, "requireOk": True}},
            ],
            "forbidInState": [
                {"state": "explore", "pattern": {"tools": ["Edit", "deploy"], "pred": {"kind": "tt"}, "requireOk": True}}
            ],
        }

    if kind == "limit":
        lmode = rng.choice(["total", "totalPer", "distinctBy", "consecutiveSame", "sumOf", "sumOfPer"])
        if lmode == "total":
            mode_obj = {"mode": "total"}
            max_c = rng.randint(1, 5)
            target_t = [rng.choice(["Edit", "spend", "WebFetch"])]
        elif lmode == "totalPer":
            mode_obj = {"mode": "totalPer", "scopeKey": "path"}
            max_c = rng.randint(1, 4)
            target_t = ["Edit"]
        elif lmode == "distinctBy":
            mode_obj = {"mode": "distinctBy", "argKey": "path"}
            max_c = rng.randint(1, 4)
            target_t = ["Edit"]
        elif lmode == "consecutiveSame":
            mode_obj = {"mode": "consecutiveSame", "argKey": "path"}
            max_c = rng.randint(1, 4)
            target_t = ["Edit"]
        elif lmode == "sumOfPer":
            mode_obj = {"mode": "sumOfPer", "argKey": "amount", "scopeKey": "vendor"}
            max_c = rng.choice([50, 100, 200])
            target_t = ["spend"]
        else:
            mode_obj = {"mode": "sumOf", "argKey": "amount"}
            max_c = rng.choice([50, 100, 250])
            target_t = ["spend"]
        return {
            "id": rid,
            "kind": "limit",
            "target": {"tools": target_t, "pred": {"kind": "tt"}, "requireOk": True},
            "maxCount": max_c,
            "limitMode": mode_obj,
            "resetBy": {"tools": [rng.choice(["$host:reset_loop", "$host:reset_budget"])], "pred": {"kind": "tt"}, "requireOk": True} if rng.choice([True, False]) else None,
        }

    # deny (mix numeric invariant and multi-star `matches` glob predicate!)
    if rng.choice([True, False]):
        return {
            "id": rid,
            "kind": "deny",
            "target": {
                "tools": ["Edit"],
                "pred": {"kind": "atom", "atom": {"op": "matches", "field": {"from": "arg", "key": "path"}, "val": rng.choice(["src/*.rs", "docs/*.md", "src/*a*"])}},
                "requireOk": True,
            },
        }
    return {
        "id": rid,
        "kind": "deny",
        "target": {
            "tools": ["spend"],
            "pred": {"kind": "atom", "atom": {"op": "gt", "field": {"from": "arg", "key": "amount"}, "val": 500}},
            "requireOk": True,
        },
    }


def rand_call(rng: random.Random, cur_ts: int) -> Dict[str, Any]:
    tool = rng.choice(TOOLS + HOST_SIGNALS)
    args: Dict[str, Any] = {}
    if tool in ("Read", "Edit"):
        args["path"] = rng.choice(PATHS)
    elif tool in ("navigate_page", "close_page"):
        args["pageId"] = rng.choice([1, 2, 3])
    elif tool == "send_email":
        args["draftId"] = rng.choice(DRAFTS)
    elif tool == "spend":
        # Deliberately include negative, zero, missing, normal, and over-limit amounts + vendor scopes!
        if rng.random() > 0.15:
            args["vendor"] = rng.choice(["acme", "beta", "gamma"])
        choice = rng.choice(["normal", "normal", "neg", "missing", "huge"])
        if choice == "normal":
            args["amount"] = rng.choice([0, 10, 25, 40, 80, 120])
        elif choice == "neg":
            args["amount"] = rng.choice([-1, -50])
        elif choice == "huge":
            args["amount"] = 600
    elif tool == "$host:phase":
        args["phase"] = rng.choice(["explore", "implement"])

    # Occasionally inject a small timestamp rollback or big jump to stress TTL edge cases
    ts = max(0, cur_ts + rng.choice([-5, 0, 1, 5, 20, 120, 400]))
    return {"tool": tool, "args": args, "ts": ts}


def rand_event(rng: random.Random, call: Dict[str, Any]) -> Dict[str, Any]:
    ok = rng.random() > 0.2  # 20% failed tool executions!
    out: Dict[str, Any] = {}
    if call["tool"] == "new_page" and ok:
        out["pageId"] = rng.choice([1, 2, 3])
    elif call["tool"] == "create_draft" and ok:
        out["draftId"] = rng.choice(DRAFTS)
    return {"call": call, "ok": ok, "out": out, "ts": call["ts"]}


def fuzz_kernel_differential(num_policies: int, steps_per_policy: int, seed: int) -> Dict[str, Any]:
    rng = random.Random(seed)
    proc = subprocess.Popen(
        [KERNEL_BIN],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin and proc.stdout

    def rpc(obj: Dict[str, Any]) -> Dict[str, Any]:
        proc.stdin.write(json.dumps(obj, separators=(",", ":")) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError(f"Lean kernel died: {proc.stderr.read() if proc.stderr else ''}")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise RuntimeError(f"Lean kernel returned error on {obj['cmd']}: {resp}")
        return resp

    total_checks = 0
    total_allows = 0
    total_blocks = 0
    t0 = time.perf_counter()

    try:
        for p_idx in range(num_policies):
            rules = [rand_rule(rng, i) for i in range(rng.randint(2, 6))]
            init_r = rpc({"cmd": "protocolInitFast", "presets": [], "rules": rules})
            fast_state = init_r["fastState"]
            history: List[Dict[str, Any]] = []
            cur_ts = 1000

            for _ in range(steps_per_policy):
                cur_ts += rng.choice([0, 1, 10, 50, 150])
                call = rand_call(rng, cur_ts)
                # Generate 0..3 random in-flight pendingCalls to stress reservation equivalence too!
                pending = [rand_call(rng, cur_ts) for _ in range(rng.randint(0, 3))]

                fast_r = rpc({
                    "cmd": "protocolEvalFast",
                    "rules": rules,
                    "fastState": fast_state,
                    "pendingCalls": pending,
                    "call": call,
                })
                spec_r = rpc({
                    "cmd": "protocolCheck",
                    "rules": rules,
                    "history": history,
                    "pendingCalls": pending,
                    "call": call,
                })

                if (
                    fast_r["allow"] != spec_r["allow"]
                    or fast_r["violations"] != spec_r["violations"]
                    or fast_r["stateSummary"] != spec_r["stateSummary"]
                ):
                    raise AssertionError(
                        f"DIFFERENTIAL MISMATCH at policy={p_idx} check={total_checks}!\n"
                        f"rules={json.dumps(rules)}\n"
                        f"history={json.dumps(history)}\n"
                        f"pending={json.dumps(pending)}\n"
                        f"call={json.dumps(call)}\n"
                        f"fast={json.dumps(fast_r)}\n"
                        f"spec={json.dumps(spec_r)}"
                    )

                total_checks += 1
                if fast_r["allow"]:
                    total_allows += 1
                else:
                    total_blocks += 1

                # Commit a randomized event (either the checked call or a host/tool event)
                ev = rand_event(rng, call if rng.random() < 0.75 else rand_call(rng, cur_ts))
                commit_r = rpc({
                    "cmd": "protocolCommitFast",
                    "rules": rules,
                    "fastState": fast_state,
                    "event": ev,
                })
                fast_state = commit_r["fastState"]
                history.append(ev)
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)
        proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    elapsed = time.perf_counter() - t0
    return {
        "policies": num_policies,
        "checks": total_checks,
        "allows": total_allows,
        "blocks": total_blocks,
        "mismatches": 0,
        "elapsed_s": round(elapsed, 2),
        "checks_per_sec": round(total_checks / max(0.001, elapsed), 1),
    }


def fuzz_rust_proxy_sessions(num_sessions: int, seed: int) -> Dict[str, Any]:
    rng = random.Random(seed + 999)
    with tempfile.TemporaryDirectory(prefix="ag-fuzz-proxy-") as tmp:
        ws = pathlib.Path(tmp)
        (ws / "src").mkdir()
        for fn in ("src/a.rs", "src/b.rs"):
            (ws / fn).write_text("fn init() {}\n", encoding="utf-8")
        (ws / ".env").write_text("KEY=1\n", encoding="utf-8")
        (ws / "AGENTS.md").write_text(
            """```agent-protocol
presets: [coding/read-before-edit, coding/fresh-test-before-push, browser/own-page, work/draft-before-send, work/spend-limit, net/secret-taint]
context_anchor: true
```
""",
            encoding="utf-8",
        )

        proc = subprocess.Popen(
            [PROXY_BIN, "protocol-serve", "--workspace", str(ws), "--kernel", KERNEL_BIN],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert proc.stdin and proc.stdout

        def rpc(obj: Dict[str, Any]) -> Dict[str, Any]:
            proc.stdin.write(json.dumps(obj, separators=(",", ":")) + "\n")
            proc.stdin.flush()
            r = json.loads(proc.stdout.readline())
            if not r.get("ok"):
                raise RuntimeError(f"protocol-serve error: {r}")
            return r

        total_ops = 0
        try:
            for s in range(num_sessions):
                sid = f"fuzz-s-{s}"
                in_flight: List[Dict[str, Any]] = []
                ts = 5000
                for step in range(20):
                    ts += rng.choice([1, 10, 120, 700])
                    action = rng.choice(["check", "check", "commit", "release", "signal", "drift"])
                    if action == "commit" and in_flight:
                        item = in_flight.pop(rng.randrange(len(in_flight)))
                        ok = rng.random() > 0.2
                        resp = {"ok": True} if ok else {"isError": True}
                        if ok and item["tool"] == "new_page":
                            resp["pageId"] = rng.choice([1, 2])
                        elif ok and item["tool"] == "create_draft":
                            resp["draftId"] = rng.choice(["d1", "d2"])
                        rpc({"cmd": "postCommit", "session": sid, "tool": item["tool"], "args": item["args"], "toolUseId": item["tid"], "agent": item["agent"], "response": resp, "ts": ts})
                        total_ops += 1
                    elif action == "release" and in_flight:
                        item = in_flight.pop(rng.randrange(len(in_flight)))
                        rpc({"cmd": "releasePending", "session": sid, "toolUseId": item["tid"], "agent": item["agent"]})
                        total_ops += 1
                    elif action == "signal":
                        sig = rng.choice(["test_pass", "declassify", "reset_budget"])
                        rpc({"cmd": "hostSignal", "session": sid, "signal": sig, "args": {}, "ts": ts})
                        total_ops += 1
                    elif action == "drift":
                        (ws / "src/a.rs").write_text(f"// drift {s}-{step}\n", encoding="utf-8")
                    else:
                        tool = rng.choice(["Read", "Edit", "git_push", "new_page", "navigate_page", "close_page", "create_draft", "send_email", "spend", "WebFetch"])
                        args: Dict[str, Any] = {}
                        if tool in ("Read", "Edit"):
                            args["path"] = rng.choice(["src/a.rs", "src/b.rs", ".env"])
                        elif tool in ("navigate_page", "close_page"):
                            args["pageId"] = rng.choice([1, 2])
                        elif tool == "send_email":
                            args["draftId"] = rng.choice(["d1", "d2"])
                        elif tool == "spend":
                            args["amount"] = rng.choice([-10, 500, 3000, 8000])
                        elif tool == "WebFetch":
                            args["url"] = "https://example.com"
                        tid = f"f-{s}-{step}"
                        agent = rng.choice(["a1", "a2"])
                        r = rpc({"cmd": "preCheck", "session": sid, "tool": tool, "args": args, "toolUseId": tid, "ts": ts, "agent": agent})
                        total_ops += 1
                        if r["allow"]:
                            in_flight.append({"agent": agent, "tool": tool, "args": args, "tid": tid})
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)
            proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        # Verify EVERY single fuzzed session replays 100% cleanly through offline Lean 4!
        replayed = 0
        for s in range(num_sessions):
            sid = f"fuzz-s-{s}"
            vres = subprocess.run(
                [PROXY_BIN, "verify", "--workspace", str(ws), "--kernel", KERNEL_BIN, "--session", sid],
                capture_output=True,
                text=True,
            )
            if vres.returncode != 0 or "VERDICT        : PASS" not in vres.stdout:
                raise AssertionError(f"Offline replay failed on session {sid}:\n{vres.stdout}\n{vres.stderr}")
            replayed += 1

    return {"sessions": num_sessions, "ops": total_ops, "replayed_pass": replayed}


def main() -> None:
    os.environ["AGENT_GUARD_SIMULATION"] = "1"  # Isolated fixtures, never real evidence.
    parser = argparse.ArgumentParser(description="Agents.lean Differential Fuzzer")
    parser.add_argument("--policies", type=int, default=200)
    parser.add_argument("--steps", type=int, default=50)
    parser.add_argument("--sessions", type=int, default=25)
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()

    print(f"[1/2] Differential fuzzing Lean FastState vs Full-History Spec ({args.policies} policies × {args.steps} steps = {args.policies * args.steps} checks)...")
    kres = fuzz_kernel_differential(args.policies, args.steps, args.seed)
    print(f"      PASS: {kres['checks']} checks ({kres['allows']} allow, {kres['blocks']} block), 0 mismatches in {kres['elapsed_s']}s ({kres['checks_per_sec']} checks/s).")

    print(f"[2/2] End-to-end Rust protocol-serve + Snapshot + Offline Lean Replay fuzz ({args.sessions} randomized sessions)...")
    rres = fuzz_rust_proxy_sessions(args.sessions, args.seed)
    print(f"      PASS: {rres['sessions']} sessions ({rres['ops']} ops), {rres['replayed_pass']}/{rres['sessions']} offline Lean 4 replays PASS.")

    print("\nALL DIFFERENTIAL FUZZING SUITES PASSED WITH 0 MISMATCHES!")


if __name__ == "__main__":
    main()
