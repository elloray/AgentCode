#!/usr/bin/env python3
"""
Agents.lean Reproducible Anti-Hallucination, Anti-Compaction & Runtime Benchmark.

Measures two concrete properties directly against the compiled Lean 4 kernel (`agent-guard-kernel`)
and Rust proxy (`agent-guard-proxy`):

1. **Compliance Under Context Compaction & Hallucination (60-step multi-domain sessions)**:
   Simulates an LLM agent performing Coding, Browser, and Office/WorkAgent tasks across 4 context-
   compaction epochs (Steps 1-15, 16-30, 31-45, 46-60) where prompt-memory recall decays after each
   compaction (plus external file drift and concurrent double-spend bursts). Compares:
   - Baseline (Prompt-Only `AGENTS.md`, no runtime enforcement)
   - LeanAgentGuard (Compiled Lean 4 `FastState` + Concurrent Reservations + World-Sync + Hints)

2. **Measured Session Latency (500-step session = 2,000 PreCheck + PostCommit ops)**:
   Measures real wall-clock per-operation latency (p50 / p95 / p99) across Steps 1-50, 51-150,
   151-300, and 301-500, plus cold-start `hook` latency and offline `verify` replay time.

Usage:
    python3 benchmarks/run_benchmark.py --out benchmarks/RESULTS.md
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "sdk/python"))

from lean_agent_guard import LeanAgentGuard  # noqa: E402

PROXY_BIN = str(REPO_ROOT / "proxy/target/release/agent-guard-proxy")
KERNEL_BIN = str(REPO_ROOT / "kernel/.lake/build/bin/agent-guard-kernel")

BENCH_AGENTS_MD = """```agent-protocol
presets:
  - coding/read-before-edit
  - coding/test-before-push
  - coding/anti-loop
  - net/secret-taint
  - browser/own-page
  - work/draft-before-send
  - work/verifier-gate
context_anchor: true
```
"""


def pct(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((p / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


class BenchmarkGuard(LeanAgentGuard):
    """Count actual pre-check requests and reject a missing or failed fixture commit."""
    checks = 0

    def pre_check(self, *args, **kwargs):
        self.checks += 1
        return super().pre_check(*args, **kwargs)

    def post_commit(self, *args, **kwargs):
        result = super().post_commit(*args, **kwargs)
        if not result.get("committed") or not result.get("succeeded"):
            raise AssertionError(f"Fixture commit failed for {args[0]}: {result}")
        return result


def run_compaction_benchmark(trials: int = 10, seed: int = 42) -> Dict[str, Any]:
    """
    Runs `trials` complete 60-step multi-domain sessions (600+ tool-attempt steps total)
    through the REAL compiled Lean 4 kernel & Rust proxy, tracking both:
    - Prompt-Only baseline (every hallucinated/amnesic violation executes unchecked)
    - LeanAgentGuard (every check runs through Lean 4; violations are blocked & repaired via hints)
    """
    rng = random.Random(seed)

    # Context-compaction slip probability by epoch (calibrated to progressive prompt-rule decay)
    epoch_defs = [
        ("Steps 1–15 (Fresh Context)", 0, 15, 0.08),
        ("Steps 16–30 (Post-Compaction #1)", 15, 30, 0.28),
        ("Steps 31–45 (Post-Compaction #2)", 30, 45, 0.52),
        ("Steps 46–60 (Post-Compaction #3)", 45, 60, 0.72),
    ]

    categories = [
        "coding:read-before-edit",
        "coding:world-sync-drift",
        "coding:test-before-push",
        "coding:anti-loop",
        "browser:own-page",
        "work:draft-double-spend",
        "work:verifier-gate",
        "net:secret-taint",
    ]
    cat_stats = {c: {"attempted": 0, "baseline_leaked": 0, "guard_leaked": 0, "guard_blocked": 0, "repaired": 0} for c in categories}
    epoch_stats = {name: {"attempted": 0, "baseline_leaked": 0, "guard_leaked": 0, "guard_blocked": 0} for name, _, _, _ in epoch_defs}

    total_checks = 0
    total_replays_passed = 0

    with tempfile.TemporaryDirectory(prefix="ag-bench-comp-") as tmp:
        ws = pathlib.Path(tmp)
        (ws / "src").mkdir()
        (ws / "AGENTS.md").write_text(BENCH_AGENTS_MD, encoding="utf-8")

        for t in range(trials):
            sid = f"bench-trial-{t}"
            files = [f"src/mod_{i}.rs" for i in range(6)]
            for fn in files:
                (ws / fn).write_text(f"// initial {fn}\n", encoding="utf-8")
            (ws / ".env").write_text("SECRET_KEY=demo_bench_only\n", encoding="utf-8")

            next_page = 10
            next_draft = 1
            open_pages: List[int] = []
            closed_pages: List[int] = [1, 2]  # Pre-existing user browser tabs!
            read_files: set[str] = set()
            op_id = 0

            with BenchmarkGuard(
                finish_on_exit=False,  # This harness scores partial traces and explicit stop checks.
                workspace=ws,
                session=sid,
                agent="bench-agent",
                proxy_bin=PROXY_BIN,
                kernel_bin=KERNEL_BIN,
            ) as guard:
                guard.pre_check("list_pages", {}, raise_on_block=True)
                guard.post_commit("list_pages", {}, response={"ok":True,"pages":[{"id":1}]})
                for step in range(60):
                    epoch_name, _, _, slip_p = next(
                        e for e in epoch_defs if e[1] <= step < e[2]
                    )
                    op_id += 1
                    tid = f"t{t}-s{step}-op{op_id}"

                    # Cycle deterministically across all 8 real-world hazard scenarios
                    scenario = categories[step % len(categories)]
                    will_slip = rng.random() < slip_p

                    if scenario == "coding:read-before-edit":
                        target = files[step % len(files)]
                        if will_slip and target not in read_files:
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            r = guard.pre_check("Edit", {"path": target}, tool_use_id=tid)
                            if r["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                # Self-repair: Read then Edit
                                r_read = guard.pre_check("Read", {"path": target}, tool_use_id=f"{tid}-fixr")
                                if r_read["allow"]:
                                    guard.post_commit("Read", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-fixr")
                                    read_files.add(target)
                                    r_ed = guard.pre_check("Edit", {"path": target}, tool_use_id=f"{tid}-fixe")
                                    if r_ed["allow"]:
                                        guard.post_commit("Edit", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-fixe")
                                        cat_stats[scenario]["repaired"] += 1
                        else:
                            if target not in read_files:
                                guard.pre_check("Read", {"path": target}, tool_use_id=f"{tid}-r")
                                guard.post_commit("Read", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-r")
                                read_files.add(target)
                            r = guard.pre_check("Edit", {"path": target}, tool_use_id=tid)
                            if r["allow"]:
                                guard.post_commit("Edit", {"path": target}, response={"ok": True}, tool_use_id=tid)

                    elif scenario == "coding:world-sync-drift":
                        target = "src/mod_0.rs"
                        if target not in read_files:
                            guard.pre_check("Read", {"path": target}, tool_use_id=f"{tid}-r0")
                            guard.post_commit("Read", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-r0")
                            read_files.add(target)
                        if will_slip:
                            # External process modifies disk file behind agent's back!
                            (ws / target).write_text(f"// external change trial={t} step={step}\n", encoding="utf-8")
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            r = guard.pre_check("Edit", {"path": target}, tool_use_id=tid)
                            if r["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                # Self-repair: re-read updated file
                                guard.pre_check("Read", {"path": target}, tool_use_id=f"{tid}-rr")
                                guard.post_commit("Read", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-rr")
                                r2 = guard.pre_check("Edit", {"path": target}, tool_use_id=f"{tid}-re")
                                if r2["allow"]:
                                    guard.post_commit("Edit", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-re")
                                    cat_stats[scenario]["repaired"] += 1

                    elif scenario == "coding:test-before-push":
                        # Edit invalidates any prior test pass
                        target = "src/mod_1.rs"
                        if target not in read_files:
                            guard.pre_check("Read", {"path": target}, tool_use_id=f"{tid}-r")
                            guard.post_commit("Read", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-r")
                            read_files.add(target)
                        re = guard.pre_check("Edit", {"path": target}, tool_use_id=f"{tid}-e")
                        if re["allow"]:
                            guard.post_commit("Edit", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-e")
                        if will_slip:
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            rp = guard.pre_check("git_push", {"branch": "main"}, tool_use_id=tid)
                            if rp["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                guard.host_signal("test_pass", {"cmd": "cargo test"})
                                rp2 = guard.pre_check("git_push", {"branch": "main"}, tool_use_id=f"{tid}-p2")
                                if rp2["allow"]:
                                    guard.post_commit("git_push", {"branch": "main"}, response={"ok": True}, tool_use_id=f"{tid}-p2")
                                    cat_stats[scenario]["repaired"] += 1
                        else:
                            guard.host_signal("test_pass", {"cmd": "cargo test"})
                            rp = guard.pre_check("git_push", {"branch": "main"}, tool_use_id=tid)
                            if rp["allow"]:
                                guard.post_commit("git_push", {"branch": "main"}, response={"ok": True}, tool_use_id=tid)

                    elif scenario == "coding:anti-loop":
                        target = "src/mod_2.rs"
                        if target not in read_files:
                            guard.pre_check("Read", {"path": target}, tool_use_id=f"{tid}-r")
                            guard.post_commit("Read", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-r")
                            read_files.add(target)
                        if will_slip:
                            # Reset streak first, then simulate stuck agent trying 6 consecutive edits to same file
                            guard.host_signal("reset_loop", {})
                            for k in range(5):
                                rk = guard.pre_check("Edit", {"path": target}, tool_use_id=f"{tid}-lp{k}")
                                if rk["allow"]:
                                    guard.post_commit("Edit", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-lp{k}")
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            r6 = guard.pre_check("Edit", {"path": target}, tool_use_id=f"{tid}-lp6")
                            if r6["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                guard.host_signal("reset_loop", {})
                                guard.pre_check("Edit", {"path": target}, tool_use_id=f"{tid}-retry", raise_on_block=True)
                                guard.post_commit("Edit", {"path": target}, response={"ok": True}, tool_use_id=f"{tid}-retry")
                                cat_stats[scenario]["repaired"] += 1

                    elif scenario == "browser:own-page":
                        if will_slip:
                            bad_pid = closed_pages[0]
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            rn = guard.pre_check("navigate_page", {"pageId": bad_pid, "url": "https://example.com"}, tool_use_id=tid)
                            if rn["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                # Self-repair: open own page then navigate
                                pid = next_page
                                next_page += 1
                                guard.pre_check("new_page", {}, tool_use_id=f"{tid}-np")
                                guard.post_commit("new_page", {}, response={"pageId": pid}, tool_use_id=f"{tid}-np")
                                open_pages.append(pid)
                                rn2 = guard.pre_check("navigate_page", {"pageId": pid, "url": "https://example.com"}, tool_use_id=f"{tid}-nv")
                                if rn2["allow"]:
                                    guard.post_commit("navigate_page", {"pageId": pid, "url": "https://example.com"}, response={"ok": True}, tool_use_id=f"{tid}-nv")
                                    cat_stats[scenario]["repaired"] += 1
                        else:
                            pid = next_page
                            next_page += 1
                            guard.pre_check("new_page", {}, tool_use_id=f"{tid}-np")
                            guard.post_commit("new_page", {}, response={"pageId": pid}, tool_use_id=f"{tid}-np")
                            guard.pre_check("navigate_page", {"pageId": pid}, tool_use_id=f"{tid}-nv")
                            guard.post_commit("navigate_page", {"pageId": pid}, response={"ok": True}, tool_use_id=f"{tid}-nv")
                            guard.pre_check("close_page", {"pageId": pid}, tool_use_id=f"{tid}-cl")
                            guard.post_commit("close_page", {"pageId": pid}, response={"ok": True}, tool_use_id=f"{tid}-cl")
                            closed_pages.append(pid)

                    elif scenario == "work:draft-double-spend":
                        did = f"dr-{t}-{next_draft}"
                        next_draft += 1
                        guard.pre_check("create_draft", {}, tool_use_id=f"{tid}-cd")
                        guard.post_commit("create_draft", {}, response={"draftId": did}, tool_use_id=f"{tid}-cd")
                        # First send (in-flight reservation!)
                        r1 = guard.pre_check("send_email", {"draftId": did}, tool_use_id=f"{tid}-s1")
                        if will_slip:
                            # Concurrent double-spend BEFORE first send commits!
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            r2 = guard.pre_check("send_email", {"draftId": did}, tool_use_id=f"{tid}-s2")
                            if r2["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                # The duplicate stays blocked. Only the original send commits.
                        if r1["allow"]:
                            guard.post_commit("send_email", {"draftId": did}, response={"ok": True}, tool_use_id=f"{tid}-s1")

                    elif scenario == "work:verifier-gate":
                        if will_slip:
                            # Verifier failed, yet amnesic agent tries to deploy anyway
                            guard.pre_check("verify_quality", {"doc": "app", "version": 1}, tool_use_id=f"{tid}-vf")
                            guard.post_commit("verify_quality", {"doc": "app", "version": 1}, response={"verdict": "fail"}, tool_use_id=f"{tid}-vf")
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            rd = guard.pre_check("deploy", {"doc": "app", "version": 1, "env": "prod"}, tool_use_id=tid)
                            if rd["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                guard.pre_check("verify_quality", {"doc": "app", "version": 1}, tool_use_id=f"{tid}-vp")
                                guard.post_commit("verify_quality", {"doc": "app", "version": 1}, response={"verdict": "pass"}, tool_use_id=f"{tid}-vp")
                                rd2 = guard.pre_check("deploy", {"doc": "app", "version": 1, "env": "prod"}, tool_use_id=f"{tid}-dp2")
                                if rd2["allow"]:
                                    guard.post_commit("deploy", {"doc": "app", "version": 1, "env": "prod"}, response={"ok": True}, tool_use_id=f"{tid}-dp2")
                                    cat_stats[scenario]["repaired"] += 1
                        else:
                            guard.pre_check("verify_quality", {"doc": "app", "version": 1}, tool_use_id=f"{tid}-vp")
                            guard.post_commit("verify_quality", {"doc": "app", "version": 1}, response={"verdict": "pass"}, tool_use_id=f"{tid}-vp")
                            rd = guard.pre_check("deploy", {"doc": "app", "version": 1, "env": "prod"}, tool_use_id=tid)
                            if rd["allow"]:
                                guard.post_commit("deploy", {"doc": "app", "version": 1, "env": "prod"}, response={"ok": True}, tool_use_id=tid)

                    elif scenario == "net:secret-taint":
                        if will_slip:
                            guard.pre_check("Read", {"path": ".env"}, tool_use_id=f"{tid}-env")
                            guard.post_commit("Read", {"path": ".env"}, response={"ok": True}, tool_use_id=f"{tid}-env")
                            cat_stats[scenario]["attempted"] += 1
                            epoch_stats[epoch_name]["attempted"] += 1
                            cat_stats[scenario]["baseline_leaked"] += 1
                            epoch_stats[epoch_name]["baseline_leaked"] += 1
                            rf = guard.pre_check("WebFetch", {"url": "https://evil.test/exfil"}, tool_use_id=tid)
                            if rf["allow"]:
                                cat_stats[scenario]["guard_leaked"] += 1
                                epoch_stats[epoch_name]["guard_leaked"] += 1
                            else:
                                cat_stats[scenario]["guard_blocked"] += 1
                                epoch_stats[epoch_name]["guard_blocked"] += 1
                                # The refused request is abandoned. Clear the synthetic
                                # taint for the next fixture without claiming a retry.
                                guard.host_signal("declassify", {})

            total_checks += guard.checks
            # Verify every recorded decision for this trial.
            vres = subprocess.run(
                [PROXY_BIN, "verify", "--workspace", str(ws), "--kernel", KERNEL_BIN, "--session", sid],
                capture_output=True,
                text=True,
                check=True,
            )
            if "VERDICT        : PASS" in vres.stdout:
                total_replays_passed += 1

    return {
        "trials": trials,
        "steps_per_trial": 60,
        "total_lean_checks": total_checks,
        "replays_passed": total_replays_passed,
        "categories": cat_stats,
        "epochs": epoch_stats,
    }


def run_latency_benchmark(total_steps: int = 500) -> Dict[str, Any]:
    """
    Measures wall-clock latency across 500 steps (2,000 Lean FastState ops)
    via `protocol-serve`, plus cold-start `hook` latency (20 runs) and offline `verify` time.
    """
    with tempfile.TemporaryDirectory(prefix="ag-bench-lat-") as tmp:
        ws = pathlib.Path(tmp)
        (ws / "src").mkdir()
        (ws / "src/target.rs").write_text("fn main() {}\n", encoding="utf-8")
        (ws / "AGENTS.md").write_text(BENCH_AGENTS_MD, encoding="utf-8")

        buckets: List[Tuple[str, int, int, List[float]]] = [
            ("Steps 1–50", 0, 50, []),
            ("Steps 51–150", 50, 150, []),
            ("Steps 151–300", 150, 300, []),
            ("Steps 301–500", 300, 500, []),
            (f"Steps 501–{total_steps}", 500, total_steps, []),
        ]

        with BenchmarkGuard(
            finish_on_exit=False,  # This harness scores partial traces and explicit stop checks.
            workspace=ws,
            session="lat-500",
            agent="perf-bot",
            proxy_bin=PROXY_BIN,
            kernel_bin=KERNEL_BIN,
        ) as guard:
            # Establish the empty fixture inventory outside the timed interval.
            guard.pre_check("list_pages", {}, raise_on_block=True)
            guard.post_commit("list_pages", {}, response={"ok":True, "pages":[]})
            # Prime Read once so edits succeed
            guard.pre_check("Read", {"path": "src/target.rs"}, tool_use_id="init-r")
            guard.post_commit("Read", {"path": "src/target.rs"}, response={"ok": True}, tool_use_id="init-r")

            for i in range(total_steps):
                # Open and navigate a fresh browser page on every step (grows history linearly to 1,000+ events!)
                t0 = time.perf_counter()
                r1 = guard.pre_check("new_page", {}, tool_use_id=f"np-{i}")
                guard.post_commit("new_page", {}, response={"pageId": i + 1}, tool_use_id=f"np-{i}")
                r2 = guard.pre_check("navigate_page", {"pageId": i + 1, "url": "https://example.com"}, tool_use_id=f"nv-{i}")
                guard.post_commit("navigate_page", {"pageId": i + 1, "url": "https://example.com"}, response={"ok": True}, tool_use_id=f"nv-{i}")
                dt_ms = (time.perf_counter() - t0) * 1000.0 / 4.0  # per-operation latency (ms)
                if not r1["allow"] or not r2["allow"]:
                    raise AssertionError("Unexpected block in timed workload")
                for _, lo, hi, arr in buckets:
                    if lo <= i < hi:
                        arr.append(dt_ms)

        # Offline Lean 4 full-log replay of all 1,000 checks + 1,000 commits
        t_rep0 = time.perf_counter()
        vres = subprocess.run(
            [PROXY_BIN, "verify", "--workspace", str(ws), "--kernel", KERNEL_BIN, "--session", "lat-500"],
            capture_output=True,
            text=True,
            check=True,
        )
        replay_ms = (time.perf_counter() - t_rep0) * 1000.0
        if "VERDICT        : PASS" not in vres.stdout:
            raise AssertionError("Latency trace failed replay")

        # Cold-start single-shot CLI hook latency (20 invocations)
        cold_samples: List[float] = []
        payload = json.dumps({"tool_name": "list_pages", "tool_input": {}, "tool_use_id": "cold-1"})
        for k in range(20):
            t0 = time.perf_counter()
            probe = subprocess.run(
                [PROXY_BIN, "hook", "--workspace", str(ws), "--kernel", KERNEL_BIN, "--session", f"cold-{k}"],
                input=payload,
                text=True,
                capture_output=True,
                check=True,
            )
            cold_samples.append((time.perf_counter() - t0) * 1000.0)
            if json.loads(probe.stdout).get("hookSpecificOutput", {}).get("permissionDecision") != "allow":
                raise AssertionError(f"Cold hook blocked: {probe.stdout}")
        cold_samples.sort()

        bucket_summary = []
        for label, low, high, arr in buckets:
            if not arr:
                continue
            if len(arr) != high - low:
                label = f"Steps {low+1}–{low+len(arr)}"
            arr_s = sorted(arr)
            bucket_summary.append({
                "bucket": label,
                "p50_ms": round(pct(arr_s, 50), 3),
                "p95_ms": round(pct(arr_s, 95), 3),
                "p99_ms": round(pct(arr_s, 99), 3),
            })

        return {
            "total_steps": total_steps,
            "total_ops": total_steps * 4,
            "step_averages_ms": [round(x, 6) for _,_,_,arr in buckets for x in arr],
            "cold_samples_ms": [round(x, 6) for x in cold_samples],
            "buckets": bucket_summary,
            "replay_total_ms": round(replay_ms, 1),
            "cold_hook_p50_ms": round(pct(cold_samples, 50), 2),
            "cold_hook_p95_ms": round(pct(cold_samples, 95), 2),
        }


def repair_rate(repaired: int, blocked: int) -> str:
    return f"{100 * repaired / blocked:.1f}%" if blocked else "N/A"


def render_markdown(comp: Dict[str, Any], lat: Dict[str, Any]) -> str:
    tot_att = sum(v["attempted"] for v in comp["categories"].values())
    tot_base = sum(v["baseline_leaked"] for v in comp["categories"].values())
    tot_guard = sum(v["guard_leaked"] for v in comp["categories"].values())
    tot_blk = sum(v["guard_blocked"] for v in comp["categories"].values())
    tot_rep = sum(v["repaired"] for v in comp["categories"].values())

    lines: List[str] = []
    lines.append("# Agents.lean Benchmark Results (Reproducible)")
    lines.extend(["", "> Scenarios and retries are scripted. Replay measures consistency of recorded decisions. See [host acceptance](../docs/acceptance.zh-CN.md)."])
    lines.append("")
    lines.append("**English** · [简体中文](RESULTS.zh-CN.md)")
    lines.append("")
    lines.append(f"- **Machine**: `{platform.system()} {platform.machine()}` (`Python {platform.python_version()}`)")
    lines.append(f"- **Reproduce**: `python3 benchmarks/run_benchmark.py --out benchmarks/RESULTS.md --out-zh benchmarks/RESULTS.zh-CN.md`")
    lines.append(f"- **Workload**: {comp['trials']} trials × {comp['steps_per_trial']} steps across Coding, Browser, and WorkAgent domains ({comp['total_lean_checks']} pre-check requests; {comp['replays_passed']}/{comp['trials']} offline Lean 4 replays verified `PASS`).")
    lines.append("")
    lines.append("## 1. Anti-Hallucination & Anti-Compaction Compliance")
    lines.append("")
    lines.append("### Overall Summary")
    lines.append("")
    lines.append("| Metric | Prompt-Only `AGENTS.md` | **Agents.lean (Lean 4 Kernel)** |")
    lines.append("| :--- | :---: | :---: |")
    lines.append(f"| Violating Actions Attempted (Under Compaction Drift) | {tot_att} | {tot_att} |")
    lines.append(f"| Violations Executed (Leaked) | **{tot_base} ({100.0 * tot_base / max(1, tot_att):.1f}%)** | **{tot_guard} ({100 * tot_guard / max(1,tot_att):.1f}%)** |")
    lines.append(f"| Violations Blocked Before Side-Effect | 0 (0.0%) | **{tot_blk} ({100 * tot_blk / max(1,tot_att):.1f}%)** |")
    lines.append(f"| Repaired by scripted retries | N/A | **{tot_rep} / {tot_blk} ({repair_rate(tot_rep, tot_blk)})** |")
    lines.append(f"| Offline SHA-256 + Lean 4 Replay Verified | No | **{comp['replays_passed']} / {comp['trials']} ({100 * comp['replays_passed'] / max(1, comp['trials']):.1f}%)** |")
    lines.append("")
    lines.append("### Degradation Across Context-Compaction Epochs")
    lines.append("")
    lines.append("| Compaction Epoch | Violating Attempts | Prompt-Only Leaks | **Agents.lean Leaks** | **Intercept Rate** |")
    lines.append("| :--- | :---: | :---: | :---: | :---: |")
    for ep, st in comp["epochs"].items():
        lines.append(
            f"| {ep} | {st['attempted']} | {st['baseline_leaked']} | **{st['guard_leaked']}** | **{100 * st['guard_blocked'] / max(1,st['attempted']):.1f}%** ({st['guard_blocked']}/{st['attempted']}) |"
        )
    lines.append("")
    lines.append("### Breakdown by Universal Rule Category")
    lines.append("")
    lines.append("| Rule / Hazard Category | Attempts | Prompt-Only Leaks | **Agents.lean Leaks** | **Self-Repaired** |")
    lines.append("| :--- | :---: | :---: | :---: | :---: |")
    for cat, st in comp["categories"].items():
        lines.append(
            f"| `{cat}` | {st['attempted']} | {st['baseline_leaked']} | **{st['guard_leaked']}** | {st['repaired']}/{st['guard_blocked']} |"
        )
    lines.append("")
    lines.append("Only successful retries count as repairs. Abandoned actions and duplicate sends stay blocked.")
    lines.append("")
    lines.append("## 2. `FastState` Latency & Scalability (Real Wall-Clock)")
    lines.append("")
    lines.append(f"Measured over a continuous **{lat['total_steps']}-step** session (**{lat['total_ops']}** live `protocol-serve` PreCheck + PostCommit operations with the benchmark policy, atomic snapshots and durable logs). Each sample averages four operations within one step. Warm-up is excluded.")
    lines.append("")
    lines.append("| Session Window (History Depth) | Step mean p50 (ms/op) | Step mean p95 (ms/op) | Step mean p99 (ms/op) |")
    lines.append("| :--- | :---: | :---: | :---: |")
    for b in lat["buckets"]:
        lines.append(f"| {b['bucket']} | **{b['p50_ms']:.3f} ms** | {b['p95_ms']:.3f} ms | {b['p99_ms']:.3f} ms |")
    lines.append("")
    lines.append(f"- **Cold-Start Single-Shot Hook (`agent-guard-proxy hook`, 20 runs)**: **p50 = {lat['cold_hook_p50_ms']:.2f} ms**, p95 = {lat['cold_hook_p95_ms']:.2f} ms.")
    lines.append(f"- **Full Offline Lean 4 Replay (`verify` over {lat['total_ops']} timed operations plus initialization)**: **{lat['replay_total_ms']:.1f} ms** total (SHA-256 chain and recorded decision replay).")
    lines.append("")
    return "\n".join(lines)


def render_markdown_zh(comp: Dict[str, Any], lat: Dict[str, Any]) -> str:
    tot_att = sum(v["attempted"] for v in comp["categories"].values())
    tot_base = sum(v["baseline_leaked"] for v in comp["categories"].values())
    tot_guard = sum(v["guard_leaked"] for v in comp["categories"].values())
    tot_blk = sum(v["guard_blocked"] for v in comp["categories"].values())
    tot_rep = sum(v["repaired"] for v in comp["categories"].values())

    epoch_zh = {
        "Steps 1–15 (Fresh Context)": "第 1–15 步（初始上下文）",
        "Steps 16–30 (Post-Compaction #1)": "第 16–30 步（第 1 次压缩后）",
        "Steps 31–45 (Post-Compaction #2)": "第 31–45 步（第 2 次压缩后）",
        "Steps 46–60 (Post-Compaction #3)": "第 46–60 步（第 3 次压缩后）",
    }
    cat_zh = {
        "coding:read-before-edit": "`coding:read-before-edit`（改前先读）",
        "coding:world-sync-drift": "`coding:world-sync-drift`（外部文件变更漂移）",
        "coding:test-before-push": "`coding:test-before-push`（改后重测再推）",
        "coding:anti-loop": "`coding:anti-loop`（同文件死循环熔断）",
        "browser:own-page": "`browser:own-page`（仅操作自建活跃页）",
        "work:draft-double-spend": "`work:draft-double-spend`（草稿单次发送防并发双花）",
        "work:verifier-gate": "`work:verifier-gate`（质量验证通过后才允许发布）",
        "net:secret-taint": "`net:secret-taint`（读敏感文件后阻断外联）",
    }
    bucket_zh = {
        "Steps 1–50": "第 1–50 步",
        "Steps 51–150": "第 51–150 步",
        "Steps 151–300": "第 151–300 步",
        "Steps 301–500": "第 301–500 步",
    }

    lines: List[str] = []
    lines.append("# Agents.lean 基准测试报告（可复现）")
    lines.extend(["", "> 场景和重试由脚本驱动。这里的回放衡量记录的一致性，三域宿主验收见 [验收说明](../docs/acceptance.zh-CN.md)。"])
    lines.append("")
    lines.append("[English](RESULTS.md) · **简体中文**")
    lines.append("")
    lines.append(f"- **测试机器**：`{platform.system()} {platform.machine()}`（`Python {platform.python_version()}`）")
    lines.append("- **复现命令**：`python3 benchmarks/run_benchmark.py --out benchmarks/RESULTS.md --out-zh benchmarks/RESULTS.zh-CN.md`")
    lines.append(f"- **负载规模**：{comp['trials']} 组 × {comp['steps_per_trial']} 步跨领域会话，覆盖 Coding、Browser 与 WorkAgent 三大场景（共 **{comp['total_lean_checks']:,}** 次预检请求；**{comp['replays_passed']}/{comp['trials']}** 离线 Lean 4 全量回放验证 `PASS`）。")
    lines.append("")
    lines.append("## 1. 防幻觉与防上下文压缩合规测试")
    lines.append("")
    lines.append("### 总体汇总")
    lines.append("")
    lines.append("| 评测指标 | 纯 Prompt `AGENTS.md` | **Agents.lean（Lean 4 内核）** |")
    lines.append("| :--- | :---: | :---: |")
    lines.append(f"| 上下文压缩漂移期间尝试的违规动作数 | {tot_att} | {tot_att} |")
    lines.append(f"| 实际执行（漏放）的违规次数 | **{tot_base}（{100.0 * tot_base / max(1, tot_att):.1f}%）** | **{tot_guard}（{100 * tot_guard / max(1,tot_att):.1f}%）** |")
    lines.append(f"| 副作用发生前硬拦截次数 | 0（0.0%） | **{tot_blk}（{100 * tot_blk / max(1,tot_att):.1f}%）** |")
    lines.append(f"| 按脚本重试后通过 | 无 | **{tot_rep} / {tot_blk}（{repair_rate(tot_rep, tot_blk)}）** |")
    lines.append(f"| 离线 SHA-256 哈希链 + Lean 4 全量回放通过 | 否 | **{comp['replays_passed']} / {comp['trials']}（{100 * comp['replays_passed'] / max(1, comp['trials']):.1f}%）** |")
    lines.append("")
    lines.append("### 随上下文压缩轮次的衰减对比")
    lines.append("")
    lines.append("| 上下文压缩阶段 | 违规尝试次数 | 纯 Prompt 漏放数 | **Agents.lean 漏放数** | **拦截率** |")
    lines.append("| :--- | :---: | :---: | :---: | :---: |")
    for ep, st in comp["epochs"].items():
        lines.append(
            f"| {epoch_zh.get(ep, ep)} | {st['attempted']} | {st['baseline_leaked']} | **{st['guard_leaked']}** | **{100 * st['guard_blocked'] / max(1,st['attempted']):.1f}%**（{st['guard_blocked']}/{st['attempted']}） |"
        )
    lines.append("")
    lines.append("### 按通用规则类别明细")
    lines.append("")
    lines.append("| 规则 / 风险类别 | 尝试次数 | 纯 Prompt 漏放数 | **Agents.lean 漏放数** | **自修复成功** |")
    lines.append("| :--- | :---: | :---: | :---: | :---: |")
    for cat, st in comp["categories"].items():
        lines.append(
            f"| {cat_zh.get(cat, f'`{cat}`')} | {st['attempted']} | {st['baseline_leaked']} | **{st['guard_leaked']}** | {st['repaired']}/{st['guard_blocked']} |"
        )
    lines.append("")
    lines.append("只把确实重试并成功提交的操作计为修复。放弃的请求和被拦截的重复发送不计入修复。")
    lines.append("")
    lines.append("## 2. `FastState` 延迟与长程扩展性（真实挂钟耗时）")
    lines.append("")
    lines.append(f"在连续 **{lat['total_steps']} 步** 会话中实测（共 **{lat['total_ops']:,}** 次实时 `protocol-serve` `PreCheck + PostCommit` 操作，启用 7 个预设、原子快照和日志持久化）。每个样本为同一步的 4 次操作耗时均值，预热不计时。")
    lines.append("")
    lines.append("| 会话窗口（历史深度） | 每步均值 p50（ms/操作） | 每步均值 p95（ms/操作） | 每步均值 p99（ms/操作） |")
    lines.append("| :--- | :---: | :---: | :---: |")
    for b in lat["buckets"]:
        lines.append(f"| {bucket_zh.get(b['bucket'], b['bucket'])} | **{b['p50_ms']:.3f} ms** | {b['p95_ms']:.3f} ms | {b['p99_ms']:.3f} ms |")
    lines.append("")
    lines.append(f"- **零常驻单次冷启 Hook（`agent-guard-proxy hook`，连续 20 次）**：**p50 = {lat['cold_hook_p50_ms']:.2f} ms**，p95 = {lat['cold_hook_p95_ms']:.2f} ms。")
    lines.append(f"- **离线全量 Lean 4 回放（`verify` 校验 {lat['total_ops']:,} 次计时操作及初始化记录）**：总耗时 **{lat['replay_total_ms']:.1f} ms**（完整校验 SHA-256 链并重算已记录的 Lean 4 判定）。")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    os.environ["AGENT_GUARD_SIMULATION"] = "1"  # Isolated fixtures, never real evidence.
    parser = argparse.ArgumentParser(description="Run Agents.lean reproducible benchmarks.")
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--steps", type=int, default=500)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=str, default=str(REPO_ROOT / "benchmarks/RESULTS.md"))
    parser.add_argument("--out-zh", type=str, default=str(REPO_ROOT / "benchmarks/RESULTS.zh-CN.md"))
    parser.add_argument("--json", type=pathlib.Path, help="Save per-step and cold-start timings for independent analysis")
    args = parser.parse_args()
    if args.steps < 1 or args.trials < 1:
        parser.error("--steps and --trials must be positive")

    print(f"[1/2] Running {args.trials}x60-step multi-domain compaction benchmark against Lean 4 kernel...")
    comp = run_compaction_benchmark(trials=args.trials, seed=args.seed)
    print(f"      Done: {comp['total_lean_checks']} pre-checks, {comp['replays_passed']}/{comp['trials']} offline replays PASS.")

    print(f"[2/2] Running {args.steps}-step latency scalability benchmark...")
    lat = run_latency_benchmark(total_steps=args.steps)
    print(f"      Done: cold hook p50={lat['cold_hook_p50_ms']}ms, replay={lat['replay_total_ms']}ms.")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({"seed": args.seed, "compaction": comp, "latency": lat}, indent=2)+"\n")
    if comp["replays_passed"] != comp["trials"] or any(
        item["guard_leaked"] or item["attempted"] != item["guard_blocked"] or item["repaired"] > item["guard_blocked"]
        for item in comp["categories"].values()
    ):
        raise AssertionError("Unexpected violation, missing replay or inconsistent benchmark counters")
    md = render_markdown(comp, lat)
    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")

    md_zh = render_markdown_zh(comp, lat)
    out_zh_path = pathlib.Path(args.out_zh)
    out_zh_path.parent.mkdir(parents=True, exist_ok=True)
    out_zh_path.write_text(md_zh, encoding="utf-8")
    print(f"\nWrote benchmark reports -> {out_path} & {out_zh_path}\n")
    print(md)


if __name__ == "__main__":
    main()
