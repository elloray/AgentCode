"""Prove the Codex-to-Vim fixture, including the four denials. Use trusted sources."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "Handoff.lean.in"
PIN = "42c27a665e70f514273e3195d1a1d1ddb0993d298f5050d1d4780a644911c4bc"
ROOTS = ["AgentGuard.L1.Runtime.Handoff." + name for name in (
    "first_edit_denied", "agrees", "preserved", "arbitrary_prefix", "fixture",
    "channel_matters", "journal_matches", "effects_match")]
INPUTS = {"setup", "frames", "journal", "before", "after", "exported", *map(str, range(9))}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 65536,
            "expected a small regular fixture file")
    return path.read_bytes()


def capture(host, fixture, expected_build):
    def as_bytes(x):
        return fixture.compact(x).encode()
    journal = read(host / "exchange.ndjson")
    rows = journal.split(b"\n")
    require(len(rows) == 10 and rows.pop() == b"", "expected nine newline-terminated exchanges")
    log = fixture.parse(read(host / "managed/ledger.json"))
    genesis, records = log["genesis"], log["records"]
    require(genesis["build"] == expected_build and len(records) == 5, "unexpected experiment")
    head = sha(as_bytes(genesis))
    for record in records:
        require(record["parent"] == head, "broken chain")
        head = sha(as_bytes(record))
    require(fixture.parse(read(host / "anchor/HEAD")) == {"ready": {"head": head}}, "stale head")
    objects = [{"key": fixture.KEY, "version": 1, "text": fixture.NEW}]
    evidence = {"tests": {"executed": 2, "scope": sha(as_bytes(objects))}}
    require([r["receipt"] for r in records] == ["local"] * 3 + [evidence, "local"],
            "unexpected receipts")
    data = {"journal": journal, "setup": as_bytes(genesis["setup"]),
            "frames": as_bytes([r["frame"] for r in records])}
    data.update({str(i): line for i, line in enumerate(rows)})
    for field, part in [("before", "unmanaged"), ("after", "managed/live"), ("exported", "export")]:
        data[field] = read(host / part / fixture.KEY)
    return data


def prove(kernel, out, audit):
    def run(label, *cmd, stdin=None):
        log = out / (label + ".log")
        with log.open("xb") as target:
            proc = subprocess.run(["lake", *cmd], cwd=kernel, stdin=stdin, stdout=target,
                                  stderr=subprocess.STDOUT, timeout=900)
        output = log.read_text()
        if proc.returncode:
            print(output[-2400:], file=sys.stderr)
            proc.check_returncode()
        return output

    run("build", "build", "AgentGuard.L1.Runtime.Client")
    result = run("handoff", "env", "lean", "-o", ".lake/build/lib/lean/Handoff.olean",
                 str(kernel / "Handoff.lean"))
    require("warning:" not in result, "unexpected proof warning")
    run("fresh", "env", "leanchecker", "--fresh", "-v", "Handoff")
    proof = out / "handoff.ndjson"
    with proof.open("xb") as dest, (out / "export.log").open("xb") as err:
        subprocess.run(["lake", "env", "leanexport", "Handoff", "--", *ROOTS], cwd=kernel,
                       stdout=dest, stderr=err, timeout=900, check=True)
    meta = audit.inventory(proof, set(ROOTS))
    audit.check_runtime(meta)
    cfg = out / "nanoda.json"
    cfg.write_text(json.dumps(dict(use_stdin=True, num_threads=4, stack_size_bytes=134217728,
        permitted_axioms=sorted(audit.STANDARD), unpermitted_axiom_hard_error=True,
        nat_extension=True, string_extension=True, print_success_message=True,
        pp_to_stdout=True, pp_declars=ROOTS)))
    with proof.open("rb") as stream:
        report = run("nanoda", "env", "nanoda_bin", str(cfg), stdin=stream)
    require(re.search(r"Checked [1-9][0-9]* declarations with no errors", report), "nanoda")
    require("Lean default kernel accepts the solution" in
            run("leanchecker", "env", "leanchecker", "--from-export", str(proof)), "leanchecker")
    require(re.search(r"checked [1-9][0-9]* declarations",
            run("lean4lean", "env", "lean4lean", "--import", str(proof))), "lean4lean")
    require(sha(proof.read_bytes()) == meta["sha256"], "proof changed")
    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="trusted project root or kit/source")
    parser.add_argument("--out", type=Path, required=True)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--host", type=Path, help="fresh handoff/host from run_lab.py")
    inputs.add_argument("--data", type=Path, help="portable fixed data directory")
    parser.add_argument("--expect-build", default=PIN, help="trusted build ID for --host")
    parser.add_argument("--expect-proof", help="expected export SHA-256 for fixed inputs only")
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    lab = root / "examples/l1-host-lab"
    src = (args.host or args.data).resolve(strict=True)
    out = args.out.resolve()
    require(not any(out.is_relative_to(base) for base in (src, root, HERE)),
            "choose a new output directory outside source and inputs")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="l1-handoff-") as work:
        stage = Path(work).resolve() / "stage"
        with (out / "stage.log").open("xb") as log:
            subprocess.run([sys.executable, "-I", "-B", str(lab / "stage.py"), "--source",
                            str(root), "--dest", str(stage)], check=True, stdout=log)
        sys.path[:0] = [str(lab), str(stage / "scripts")]
        import fixture
        import verify_l1
        data = (capture(src, fixture, args.expect_build) if args.host else
                {name: read(src / name) for name in sorted(INPUTS)})
        require(set(data) == INPUTS, "unexpected inputs")
        kernel = stage / "kernel"
        code = read(TEMPLATE)
        (kernel / "Handoff.lean").write_bytes(code)
        (kernel / "hdata").mkdir()
        for name, blob in data.items():
            (kernel / "hdata" / name).write_bytes(blob)
        shutil.copytree(kernel / "hdata", out / "data")
        meta = prove(kernel, out, verify_l1)
        if args.expect_proof:
            require(meta["sha256"] == args.expect_proof, "unexpected proof digest")
        summary = {"roots": ROOTS, "proof": meta, "template": sha(code),
                   "data": {k: sha(data[k]) for k in sorted(data)}}
        (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps({"accepted": ["nanoda", "leanchecker", "lean4lean"], "proof": meta}))


if __name__ == "__main__":
    main()
