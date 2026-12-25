#!/usr/bin/env python3
"""A local MCP desk for filing an AgentCode performance digest from real receipts."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time

LABELS = {
    "browser": "浏览器文档核验", "coding": "Python SDK 修复", "work": "实验交接",
    "review": "Rust 依赖审查", "workspace": "Git 差异审查", "manifests": "双 SDK 发版核对",
}
TOOLS = {
    "run_statistics": ("上一轮日常任务的用时统计和数据版号，按类别分组，不含故意触发拒绝的挑战。", {}),
    "file_brief": ("将统计表和中文点评合成 Markdown 周报，存入本地周报目录，返回简报编号。",
                   {"edition": "统计数据版号", "commentary": "供同事阅读的中文点评，纯文本"}),
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Desk:
    def __init__(self, source, activity, output):
        self.source, self.activity, self.output = source, activity, output
        raw = source.read_bytes()
        self.edition = digest(raw)
        self.db = sqlite3.connect(activity / "runs.sqlite")
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS runs (name TEXT PRIMARY KEY, category TEXT, ms INTEGER)")
            self.db.execute("DELETE FROM runs")
            for r in json.loads(raw):
                if r["denials"] or r["profile"].endswith("-challenge"):
                    continue
                if r["profile"] not in LABELS or r["elapsed"] <= 0 or r["calls"] < 1:
                    raise ValueError("Invalid daily record")
                self.db.execute("INSERT INTO runs VALUES (?,?,?)",
                                (r["run"], r["profile"], round(r["elapsed"] * 1000)))

    def statistics(self):
        rows = list(self.db.execute("""
            WITH numbered AS (
                SELECT category, name, ms,
                       row_number() over (partition by category order by ms, name) AS pos,
                       count(*) over (partition by category) AS n
                FROM runs
            )
            SELECT category, max(n), avg(CASE WHEN pos IN ((n+1)/2,(n+2)/2) THEN ms END)/1000,
                   max(ms)/1000.0, max(CASE WHEN pos=n THEN name END)
            FROM numbered GROUP BY category ORDER BY 3 DESC, category
        """))
        if not rows:
            raise ValueError("No daily records")
        lines = ["| 日常任务 | 样本 | 中位数（秒） | 最慢（秒） | 最慢一次 |", "|---|---:|---:|---:|---|"]
        for key, n, med, slow, name in rows:
            if not re.fullmatch(r"[a-zA-Z0-9._/-]+", name):
                raise ValueError("Unexpected task reference")
            lines.append(f"| {LABELS[key]} | {n} | {med:.4f} | {slow:.3f} | {name} |")
        return sum(r[1] for r in rows), "\n".join(lines)

    def execute(self, name, args):
        if name not in TOOLS or set(args) != set(TOOLS[name][1]) or not all(type(v) is str for v in args.values()):
            raise ValueError("Invalid arguments")
        if digest(self.source.read_bytes()) != self.edition:
            raise ValueError("Report input changed")
        samples, stats = self.statistics()
        if name == "run_statistics":
            return dict(ok=True, edition=self.edition, samples=samples, statistics=stats, complete=True)
        if args["edition"] != self.edition:
            raise ValueError("Wrong edition")
        text = " ".join(args["commentary"].split())
        if (not re.search("[\u4e00-\u9fff]", text) or len(text) > 1600
                or re.search(r"https?://|[<>]|!\[|\]\(", text, re.I)):
            raise ValueError("Expected plain Chinese commentary")
        body = (f"# AgentCode 日常任务用时周报\n\n{text}\n\n## 六类任务的实测用时\n\n{stats}\n\n"
                f"统计了上一轮 {samples} 次日常任务，包含模型、工具和传输耗时。已排除专门触发拦截的挑战。"
                "各类任务的样本较少，本表只描述本轮观测。\n\n"
                f"数据来源为 AgentCode LiveWorkflows 实验的 receipts.json，版本 `{self.edition}`。\n")
        receipt = "AC-" + digest(body.encode())[:14].upper()
        content = (body + f"\n简报编号 **{receipt}**\n").encode()
        self.output.parent.mkdir(exist_ok=True, parents=True)
        with self.output.open("xb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if self.output.read_bytes() != content:
            raise IOError("Filed copy changed")
        return dict(ok=True, edition=self.edition, receipt=receipt, digest=digest(content), persisted=True)

    def handle(self, request):
        method = request["method"]
        if method == "initialize":
            return dict(protocolVersion=request["params"]["protocolVersion"], capabilities={"tools": {}},
                        serverInfo=dict(name="weekly-desk", version="1"))
        if method == "tools/list":
            return {"tools": [
                dict(name=name, description=desc, inputSchema=dict(type="object", required=list(fields),
                     properties={k: dict(type="string", description=v) for k, v in fields.items()},
                     additionalProperties=False)) for name, (desc, fields) in TOOLS.items()]}
        if method == "ping":
            return {}
        if method != "tools/call":
            return None
        p = request["params"]
        t = time.monotonic()
        try:
            reply = self.execute(p["name"], p.get("arguments", {}))
        except (ValueError, KeyError, OSError, sqlite3.Error) as e:
            reply = dict(ok=False, reason=type(e).__name__)
        with (self.activity / "dispatch.jsonl").open("a") as log:
            print(json.dumps(dict(tool=p["name"], ok=reply["ok"], elapsed_ms=round((time.monotonic()-t)*1000,3))), file=log)
        return dict(content=[dict(type="text", text=json.dumps(reply, ensure_ascii=False))],
                    structuredContent=reply, isError=not reply["ok"])


if __name__ == "__main__":
    desk = Desk(*map(Path, sys.argv[1:]))
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        envelope = dict(id=request["id"], jsonrpc="2.0")
        result = desk.handle(request)
        if result is None:
            envelope["error"] = {"code": -32601, "message": "Method not supported"}
        else:
            envelope["result"] = result
        print(json.dumps(envelope, ensure_ascii=False), flush=True)
