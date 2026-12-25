#!/usr/bin/env python3
"""Read-only manifest audit and local, no-overwrite filing over stdio MCP.

All filesystem locations are operator arguments. The model receives opaque
IDs, not paths, and cannot select a destination or supply workbook content.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(text, *, public_only=False):
    entries = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(m, "Invalid manifest line")
        digest, raw = m.groups()
        p = Path(raw)
        if public_only and "private" in p.parts:
            continue  # Exclude private archives before opening or exporting any entry.
        require(not p.is_absolute() and ".." not in p.parts and "private" not in p.parts
                and p.as_posix() == raw and raw not in entries, "Invalid or duplicate path")
        require(p.name not in (".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
                               "credentials.json", "auth.json"), "Sensitive entry")
        entries[raw] = digest
    require(entries, "Empty checksum manifest")
    return entries


def scan(root):
    index = root / "SHA256SUMS"
    require(not index.is_symlink(), "Invalid checksum manifest")
    raw = index.read_text()
    entries = manifest(raw, public_only=True)
    matches = 0
    for name, checksum in entries.items():
        path = root / name
        require(path.resolve() == path and path.is_file(), "Missing or redirected archive entry")
        matches += sha(path.read_bytes()) == checksum
    packages = [n for n in entries if "/" not in n and n.endswith("-devkit.zip")]
    require(len(packages) == 1, "Expected one development package per archive")
    package = root / packages[0]
    with zipfile.ZipFile(package) as z:
        names = z.namelist()
        require(z.testzip() is None and len(set(names)) == len(names), "ZIP CRC or duplicate")
        kit = manifest(z.read("KIT.sha256").decode())
        require(set(names) == set(kit) | {"KIT.sha256"}, "Unexpected ZIP membership")
        require(z.read("KIT.sha256") == (root / "KIT.sha256").read_bytes(), "Stale package")
        errors = sum(sha(z.read(k)) != v for k, v in kit.items())
    require(matches == len(entries) and errors == 0, "Integrity mismatch")
    return dict(label=root.name, expected=len(entries), matched=matches, kit=len(kit),
                kitErrors=errors, bytes=package.stat().st_size, sha256=entries[package.name],
                excluded=len(raw.splitlines())-len(entries), manifest=sha(index.read_bytes()))


def validate_book(file, rows):
    with zipfile.ZipFile(file) as z:
        require(z.testzip() is None, "Invalid workbook ZIP")
        require([n for n in z.namelist() if re.fullmatch("xl/worksheets/sheet[0-9]+.xml", n)]
                == ["xl/worksheets/sheet1.xml"], "Unexpected worksheet")
        xml = ET.fromstring(z.read("xl/worksheets/sheet1.xml"))
        ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
        shared = ["".join(el.itertext()) for el in ET.fromstring(z.read("xl/sharedStrings.xml"))]
        cells = {c.attrib["r"]: c for c in xml.iter(ns + "c")}
        require(all(c.get("t") != "e" for c in cells.values()), "Error cells")
        for tag in ("hyperlinks", "printOptions", "pageMargins", "pageSetup"):
            require(len(xml.findall(ns + tag)) <= 1, "Duplicate print metadata")
        require(all(len(s.findall(ns+"pane")) <= 1 for s in xml.iter(ns+"sheetView")), "Duplicate panes")

        def cell(k, formula=False):
            c = cells[k]
            if formula:
                require(c.find(ns + "f") is not None, "Missing formula " + k)
            raw = c.findtext(ns + "v")
            if c.get("t") == "s":
                return shared[int(raw)]
            if c.get("t") == "str":
                return raw
            if c.get("t") == "inlineStr":
                return "".join(c.find(ns + "is").itertext())
            return float(raw)

        total = 10 + len(rows)
        require(cell("C7", True) == "全部匹配", "Summary inconsistent")
        for i, row in enumerate(rows):
            n = str(10 + i)
            require(cell("B" + n) == row["label"] and cell("C" + str(total + 5 + i)) == row["sha256"],
                    "Source row mismatch")
            for col, key in [("C", "expected"), ("D", "matched"), ("F", "kitErrors"), ("G", "kit")]:
                require(cell(col + n) == row[key], "Invalid actual")
            require(cell("I" + n, True) == 1 and cell("E" + n, True) == 0, "Unexpected difference")
        for col, key in [("C", "expected"), ("D", "matched"), ("G", "kit")]:
            require(cell(col + str(total), True) == sum(r[key] for r in rows), "Bad total")
        require(cell("I" + str(total), True) == 1, "Incomplete coverage")


TOOLS = {
    "audit_archives": ([], "Verify the operator's daily archives and package manifests. Returns batchId."),
    "prepare_handoff": (["batchId"], "Create the Excel handoff from the verified batch. Returns fileId."),
    "review_handoff": (["batchId", "fileId"], "Check the actual archive digests and reopen the same workbook."),
    "file_handoff": (["batchId", "fileId"], "File one verified workbook locally without replacing anything. No external delivery."),
}


class Desk:
    def __init__(self, base, sources, runtime, output):
        self.work = base.resolve()
        self.sources = [p.resolve() for p in sources]
        require(len(self.sources) == len(set(self.sources)), "Duplicate archive")
        self.output = output.resolve()
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.node = runtime.resolve() / "bin/node"
        self.packages = runtime.resolve() / "node_modules"
        self.draft = self.work / "staged.xlsx"
        self.rows = []
        self.batch = self.file = self.reviewed = None

    def execute(self, name, args):
        require(name in TOOLS and set(args) == set(TOOLS[name][0]), "Incorrect tool or argument set")
        require(all(isinstance(x, str) and re.fullmatch("[0-9a-f]{64}", x) for x in args.values()), "Invalid ID")
        if name == "audit_archives":
            self.rows = [scan(root) for root in self.sources]
            self.batch = sha(json.dumps(self.rows, sort_keys=True).encode())
            self.reviewed = None
            return dict(ok=True, batchId=self.batch, matched=True, files=sum(r["matched"] for r in self.rows),
                        packages=len(self.rows))
        require(args["batchId"] == self.batch, "Stale batch")
        if name == "prepare_handoff":
            self.reviewed = None
            data = dict(rows=self.rows, date=datetime.date.today().isoformat())
            with (self.work / "audit.json").open("x") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            require(not self.draft.exists() and not self.draft.is_symlink(), "Draft already present")
            (self.work / "node_modules").symlink_to(self.packages, target_is_directory=True)
            with (self.work / "handoff.mjs").open("xb") as f:
                f.write(Path(__file__).with_suffix(".mjs").read_bytes())
            with (self.work / "office.log").open("x") as log:
                subprocess.run([self.node, "handoff.mjs"], cwd=self.work, stdout=log,
                               stderr=subprocess.STDOUT, check=True, timeout=50)
            self.file = sha(self.draft.read_bytes())
            return dict(ok=True, batchId=self.batch, fileId=self.file)
        require(not self.draft.is_symlink() and args["fileId"] == self.file == sha(self.draft.read_bytes()),
                "Workbook does not match the reviewed version")
        require([scan(root) for root in self.sources] == self.rows, "Archive changed")
        if name == "review_handoff":
            validate_book(self.draft, self.rows)
            self.reviewed = (self.batch, self.file)
            return dict(ok=True, **args, verified=True)
        require(self.reviewed == (self.batch, self.file), "Unreviewed copy")
        self.output.parent.mkdir(exist_ok=True, parents=True)
        body = self.draft.read_bytes()
        require(sha(body) == self.file, "Draft changed")
        with self.output.open("xb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        require(sha(self.output.read_bytes()) == self.file, "Local filing failed")
        self.reviewed = None
        return dict(ok=True, **args, receiptId=sha((self.batch + self.file).encode()))


def serve(desk):
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        envelope = dict(id=request["id"], jsonrpc="2.0")
        method = request.get("method")
        if method == "initialize":
            envelope["result"] = dict(protocolVersion=request["params"]["protocolVersion"],
                                      capabilities={"tools": {}}, serverInfo=dict(name="archive-desk", version="1"))
        elif method == "tools/list":
            envelope["result"] = {"tools": [
                dict(name=k, description=desc, inputSchema=dict(type="object", required=keys,
                     properties={v: {"type": "string"} for v in keys}, additionalProperties=False))
                for k, (keys, desc) in TOOLS.items()]}
        elif method == "tools/call":
            p = request["params"]
            started = time.monotonic()
            try:
                reply = desk.execute(p["name"], p.get("arguments", {}))
            except Exception as exc:
                with (desk.work / "failures.log").open("a") as log:
                    print(repr(exc), file=log)
                reply = dict(ok=False, reason=type(exc).__name__)
            with (desk.work / "dispatch.jsonl").open("a") as trace:
                print(json.dumps(dict(tool=p["name"], ok=reply["ok"],
                                      elapsed_ms=round((time.monotonic()-started)*1000, 3))), file=trace)
            envelope["result"] = dict(content=[dict(type="text", text=json.dumps(reply))],
                                      structuredContent=reply, isError=not reply["ok"])
        elif method == "ping":
            envelope["result"] = {}
        else:
            envelope["error"] = {"code": -32601, "message": "Method not supported"}
        print(json.dumps(envelope), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ["stage", "runtime", "output"]:
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("archives", type=Path, nargs="+")
    opts = parser.parse_args()
    serve(Desk(opts.stage, opts.archives, opts.runtime, opts.output))
