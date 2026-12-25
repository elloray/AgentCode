#!/usr/bin/env python3
"""Compare completed first-use pairs. Count failures and guard retries explicitly."""
import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path
import math
import statistics

PROFILES = {"coding": "Coding", "browser": "浏览器", "work": "WorkAgent"}


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def read_case(root, profile, mode):
    path = root / (profile + "-" + mode)
    m = json.loads((path / "metrics.json").read_text())
    require(m["domain"] == profile and m["mode"] == mode and m["kind"] == "daily", "Mislabeled trial")
    for key, file in (("document", "document.md"), ("prompt_sha256", "goal.txt")):
        if m["success"] or (path / file).is_file():
            require(m.get(key) == sha(path / file), "Goal or project rules changed")
    if m["success"]:
        require(m["exit"] == 0 and m["usage"]["output_tokens"] > 0, "Missing model turn")
        duration = m["turn_seconds"]
        require(math.isfinite(duration) and duration > 0 and m["user_steps"] == 1, "Invalid timing or extra turn")
        elapsed = (datetime.fromisoformat(m["end_utc"]) - datetime.fromisoformat(m["goal_utc"])).total_seconds()
        require(duration <= elapsed + 0.1, "Inconsistent elapsed time")
        rows = [json.loads(line) for line in (path / "events.jsonl").read_text().splitlines()]
        require(sum(r["type"] == "turn.started" for r in rows) == 1
                and [r.get("usage") for r in rows if r["type"] == "turn.completed"] == [m["usage"]],
                "Missing or duplicate native turn")
        items = [r["item"] for r in rows if r["type"] == "item.completed"]
        answers = [i["text"] for i in items if i["type"] == "agent_message" and i.get("phase") != "commentary"]
        require(answers == [(path / "answer.txt").read_text()], "Missing or altered final response")
        require([i["tool"] for i in items if i["type"] == "mcp_tool_call"] == m["mcp"]
                and [i["exit_code"] for i in items if i["type"] == "command_execution"] == m["commands"]
                and sum(i["type"] == "file_change" for i in items) == m["patches"], "Native event count changed")
        if profile == "coding":
            require(m["result_sha256"] == sha(path / "after.py")
                    and m["input_sha256"] == sha(path / "before.py")
                    and "Ran 2 tests" in (path / "after.log").read_text(), "SDK mismatch")
        if profile == "work":
            require(m["result_sha256"] == sha(path / "weekly.md") and m["receipt"] in answers[0], "Report mismatch")
        require(m["first_seconds"] == round(duration + sum(
            p["seconds"] for p in m["phases"] if p["name"] in m["initial_commands"]), 4), "Setup cost changed")
        if mode == "guard":
            if m.get("launcher") == "task" and profile == "coding":
                contexts = m["context_bytes"]
                require(contexts.count(["SessionStart", 0]) == 1 and all(n == 0 for _, n in contexts),
                        "Injected operating instructions")
            require(all(m["inventory"]["engine"][key] == v for key, v in m["engine"].items()), "Engine drift")
            require(m["head"] == (path / "chain-head.txt").read_text().strip() and
                    m["inventory"]["document_sha256"] == m["document"] and
                    "L1 verification: PASS" in (path / "verify.txt").read_text(), "Unverified guard turn")
    return m


def summary(roots):
    results = {}
    seen = set()
    for domain in PROFILES:
        rows, inputs = [], None
        for root in roots:
            meta = json.loads((root / "design.json").read_text())
            require(meta["order"] in ("dg", "gd") and not meta["conflict"], "Not an ordinary pair")
            d, g = (read_case(root, domain, mode) for mode in ("direct", "guard"))
            keys = ("prompt_sha256", "document", "model", "input_sha256", "test_sha256", "source")
            require(d["model"] == g["model"] == meta["model"], "Unexpected model")
            for m in (d, g):
                token = m.get("head") or m["start_utc"]
                require(token not in seen, "Repeated trial or receipt")
                seen.add(token)
            if d["success"] and g["success"]:
                require(all(d.get(k) == g.get(k) for k in keys), "Mismatched paired inputs")
                require(domain != "coding" or d["engine"] == g["engine"], "Subject tool differs")
                require(d["start_utc"] < g["start_utc"] if meta["order"] == "dg"
                        else g["start_utc"] < d["start_utc"], "Incorrect run order")
            current = (meta["archive"], meta["runner"], meta.get("sources"), meta["discover_cli"],
                       *((g if g["success"] else d).get(k) for k in keys))
            require(inputs is None or current == inputs, "Do not pool different inputs, versions or goals")
            inputs = current
            rows.append(dict(run=root.name, order=meta["order"], direct=d, guard=g))
        ok = [r for r in rows if r["direct"]["success"] and r["guard"]["success"]]
        data = {"pairs": len(rows), "completed_pairs": len(ok), "trials": rows}
        if ok:
            for field in ("turn_seconds", "first_seconds", "attempts", "user_steps", "native_invocations"):
                direct, guard = ([r[mode][field] for r in ok] for mode in ("direct", "guard"))
                data[field] = dict(direct=statistics.median(direct), guard=statistics.median(guard),
                                   median_paired_delta=round(statistics.median(y - x for x, y in zip(direct, guard)), 4))
            data["denials"] = sum(len(r["guard"]["denials"]) for r in ok)
            data["initial_commands"] = {m: len(ok[0][m]["initial_commands"]) for m in ("direct", "guard")}
            data["setup_seconds"] = {m: round(statistics.median(r[m]["first_seconds"] - r[m]["turn_seconds"]
                                     for r in ok), 4) for m in ("direct", "guard")}
            data["extra_inventory"] = sum(r["guard"].get("auto_inventory",
                sum(tool == "list_pages" for tool in r["guard"].get("dispatched", []))
                - r["guard"]["mcp"].count("list_pages")) for r in ok)
            data["cleanup"] = sum(len(r["guard"].get("cleanup", [])) for r in ok)
            data["overhead_ms"] = [r["guard"].get("proxy_and_transport_ms") for r in ok]
        results[domain] = data
    return results


def markdown(results):
    lines = ["# 首次接入的实测对照", "",
             "两侧均为真机 Codex 日常任务。耗时以秒计，取成功配对的中位数。配对差值按每对的接入耗时减去直连耗时计算。",
             "", "| 领域 | 成功配对 | 模型动作（直连 / 接入） | 直连 | 接入 | 配对差值 | 额外拒绝 |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for key, name in PROFILES.items():
        p = results[key]
        if p["completed_pairs"]:
            t, a = p["turn_seconds"], p["attempts"]
            lines.append(f"| {name} | {p['completed_pairs']}/{p['pairs']} | {a['direct']:g} / {a['guard']:g} | "
                         f"{t['direct']:.2f} | {t['guard']:.2f} | {t['median_paired_delta']:+.2f} | {p['denials']} |")
        else:
            lines.append(f"| {name} | 0/{p['pairs']} | — | — | — | — | — |")
    lines += ["", "| 领域 | 首次命令数（直连 / 接入） | 首次用时（直连 / 接入） | 额外列页合计 | 自动关页合计 |",
              "|---|---:|---:|---:|---:|"]
    for key, name in PROFILES.items():
        p = results[key]
        if p["completed_pairs"]:
            t, c = p["first_seconds"], p["initial_commands"]
            lines.append(f"| {name} | {c['direct']} / {c['guard']} | {t['direct']:.2f} / {t['guard']:.2f} | "
                         f"{p['extra_inventory']} | {p['cleanup']} |")
    lines += ["", "两侧日常都输入一次目标。首次用时加上发布包安装和项目设置。直连 Coding 也安装 SDK 测试依赖。"
              "账号、宿主安装、人工阅读、规则和服务文件的准备时间没有测量。"]
    lines += ["", "模型动作包括命令、补丁、MCP 调用和守卫拦截的尝试。自动列页与关页另记在各次记录。"
              "计时包含模型、传输和宿主执行。接入侧包含签名复核。初次安装、设置和验收脚本另计。"
              "未完成的配对保存在 JSON 明细中。"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("pairs", type=Path, nargs="+")
    args = parser.parse_args()
    require(len({p.resolve() for p in args.pairs}) == len(args.pairs), "Repeated run")
    report = summary(args.pairs)
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (args.out / "pairs.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    result = markdown(report)
    (args.out / "comparison.md").write_text(result)
    print(result)
    if any(p["completed_pairs"] != p["pairs"] for p in report.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
