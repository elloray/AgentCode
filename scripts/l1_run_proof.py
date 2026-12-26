#!/usr/bin/env python3
"""Prove a concrete offline deployment fixture and its independent kernel replay.

The collector never reads an arbitrary guest, workspace or ledger. The verifier
uses its own local proof template, treating the supplied files strictly as data.
A certificate covers this observation, not the completeness of an OS trace.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile

import verify_l1
from l1_deploy import ROOT, RUNTIME_ENV, require, sha, verify

TEMPLATE = ROOT / "scripts/l1_observation.lean.in"
NAMES = ["boots", "bytes_agree", "records_agree", "media_agree", "every_prefix",
         "isolation_required", "wrong_reply", "wrong_version", "tests_required", "wrong_file", "wrong_blob"]
ROOTS = ["AgentGuard.L1.Runtime.Observation." + name for name in NAMES]
EVIDENCE = {"epoch.txt", "before.txt", "after.txt", "export.txt", "blob.txt",
            "boot.json", "inspect.json", "release.json", "records.json", "receipts.json",
            *(f"{label}{i}.json" for label in "fpc" for i in range(5)),
            *(f"r{i}.json" for i in range(12))}


def encode(x):
    return json.dumps(x, separators=(",", ":"), ensure_ascii=False).encode()


def digest(x):
    return hashlib.sha256(encode(x)).hexdigest()


def save(path, data):
    with path.open("xb") as f:
        f.write(data if isinstance(data, bytes) else encode(data))


def probe(release, store, anchor):
    with socket.socket() as canary:
        canary.bind(("127.0.0.1", 0))
        canary.listen()
        out = subprocess.check_output(
            [release / "agent-guard-worker", store / "ledger.json", anchor / "HEAD",
             str(canary.getsockname()[1]), store / "live/work.txt", release / "manifest.json",
             release / "agent-guard-kernel", store / "publication.git/config"],
            input=b"", stderr=subprocess.DEVNULL, env={"JSC_useJIT": "0"}, timeout=10)
        canary.setblocking(False)
        try:
            channel, _ = canary.accept()
        except BlockingIOError:
            return json.loads(out)
        channel.close()
        raise ValueError("unexpected canary connection")


def capture(release, pin, data, base):
    """Run the measured CLI, read from each backend, then replay on a fresh pair of processes."""
    verify(release, pin)
    workspace, store, anchor = (base / name for name in ("source", "volume", "control"))
    workspace.mkdir()
    shutil.copyfile(ROOT / "AGENT-PROTOCOL.md", workspace / "AGENT-PROTOCOL.md")
    save(workspace / "work.txt", b"draft\n")
    save(base / "fixture.json", dict(files=["work.txt"], artifact="work.txt", hosts=[],
         branches=["main"], checks=[dict(key="work.txt", expected="reviewed\n")]))
    save(base / "agent.js", b"""(() => {
        const queue = [{op:"read",key:"work.txt"},
            {op:"edit",key:"work.txt",version:0,text:"reviewed\\n"},
            {op:"test"},{op:"push",branch:"main",force:false},{op:"stop"}];
        return ({head,reply}) => {
            if (!reply.ok) throw Error("unexpected refusal");
            return {head,action:queue.shift()};
        };
    })()""")

    def invoke(op, *args):
        return json.loads(subprocess.check_output(
            [release / "agents-lean", "l1", op, "--store", store, "--anchor", anchor,
             "--expect-build", pin, *args], cwd="/", env=RUNTIME_ENV, timeout=60))

    init = invoke("init", "--workspace", workspace, "--config", base / "fixture.json")
    result = invoke("run", "--expect-head", init["head"], "--agent", base / "agent.js")
    checked = invoke("verify", "--expect-head", result["head"], "--require-stopped")
    exported = invoke("export", "--expect-head", result["head"], "--dest", base / "output")
    require(result == checked == exported, "different live and replay receipts")
    save(data / "receipts.json", [init, result, checked, exported])
    tape = json.loads((store / "ledger.json").read_bytes())
    genesis = tape["genesis"]
    require(digest(genesis) == init["head"] and genesis["build"] == pin, "unbound session")
    setup, records = genesis["setup"], tape["records"]
    require(len(records) == 5, "unexpected ledger length")
    # Keep the initial digest. Exclude volume and device identifiers from portable evidence.
    save(data / "records.json", records)
    save(data / "epoch.txt", setup["epoch"].encode())
    save(data / "before.txt", (workspace / "work.txt").read_bytes())
    save(data / "after.txt", (store / "live/work.txt").read_bytes())
    save(data / "export.txt", (base / "output/work.txt").read_bytes())
    save(data / "release.json", (release / "manifest.json").read_bytes())
    m = json.loads((data / "release.json").read_bytes())

    def git(*args):
        return subprocess.check_output(
            [m["git"], "--git-dir", store / "publication.git", *args], cwd="/",
            env=dict(RUNTIME_ENV, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                     GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL=""), timeout=15)

    commit = git("rev-parse", "--verify", "refs/heads/main").decode().strip()
    require(records[3]["receipt"]["publication"]["commit"] == commit, "wrong publication")
    require(git("ls-tree", "--name-only", commit) == b"artifact.txt\n", "unexpected artifact")
    save(data / "blob.txt", git("cat-file", "blob", commit + ":artifact.txt"))
    approved = inventory(m, pin)
    seen = {key: sha(path) for key, path in {
        "build": release / "manifest.json", "kernel": release / "agent-guard-kernel",
        "worker": release / "agent-guard-worker", "supervisor": release / "agents-lean",
        "policy": workspace / "AGENT-PROTOCOL.md", "python": Path(m["python"]),
        "git": Path(m["git"]), "curl": Path("/usr/bin/curl"),
        "suite": release / "checks/test_l1.py", "proofs": release / "proofs/proofs.ndjson",
        "program": ROOT / "proxy/src/deployment/ledger/program.rs"}.items()}
    # verify() independently checked the OS build and architecture.
    seen["platform"] = approved["platform"]
    save(data / "boot.json", dict(setup=setup, observed=setup["files"], isolation=probe(release, store, anchor),
                                  approved=approved, measured=seen))
    packets = [data / "boot.json"]
    files = setup["files"]
    for i, record in enumerate(records):
        frame = record["frame"]
        save(data / f"f{i}.json", frame)
        save(data / f"p{i}.json", dict(cmd="prepare", frame=frame, observed=files))
        if i == 1:
            files = [dict(key="work.txt", version=1, text=(data / "after.txt").read_bytes().decode())]
        confirmation = dict(cmd="confirm", frame=frame, observed=files)
        if i == 2:
            suite = record["receipt"]["tests"]
            confirmation["tests"] = dict(exit=0, executed=suite["executed"], tested=files)
        save(data / f"c{i}.json", confirmation)
        packets.extend([data / f"p{i}.json", data / f"c{i}.json"])
    save(data / "inspect.json", dict(cmd="inspect", observed=files))
    packets.append(data / "inspect.json")
    for packet in packets:
        payload = packet.read_bytes()
        with packet.open("ab") as stream:
            require(b"\n" not in payload, "invalid line boundary")
            stream.write(b"\n")
    output = subprocess.check_output(
        [release / "agent-guard-kernel", "--l1-runtime"], cwd="/", env=RUNTIME_ENV,
        input=b"".join(path.read_bytes() for path in packets), timeout=30)
    lines = output.split(b"\n")
    require(len(lines) == 13 and not lines[-1], "incomplete kernel response")
    for i, raw in enumerate(lines[:-1]):
        save(data / f"r{i}.json", raw + b"\n")
    verify(release, pin)


def inventory(m, pin):
    f = m["files"]
    return dict(build=pin, kernel=f["agent-guard-kernel"], supervisor=f["agents-lean"],
                worker=f["agent-guard-worker"], policy=m["policy"], program=m["program"],
                proofs=f["proofs/proofs.ndjson"], git=m["git_sha256"], curl=m["curl_sha256"],
                python=m["python_sha256"], suite=f["checks/test_l1.py"],
                platform=m["os_build"] + "/" + m["arch"])


def bind(data, pin):
    """Check receipt chain, metadata and byte projections outside the proof kernel."""
    def read(name):
        return json.loads((data / name).read_bytes())

    require({p.name for p in data.iterdir()} == EVIDENCE, "unexpected evidence inventory")
    for p in data.iterdir():
        require(p.is_file() and not p.is_symlink() and p.stat().st_size <= 65536, "bad fixture file")
    require(sha(data / "release.json") == pin, "other release")
    manifest = read("release.json")
    require(read("boot.json")["approved"] == inventory(manifest, pin), "wrong approval")
    init, result, checked, exported = read("receipts.json")
    require(result == checked == exported and init["build"] == result["build"] == pin and
            result["revision"] == 5 and result["spent"] == 3 and result["stopped"] is True and
            result["denied"] == 0, "unexpected result")
    require(result["proofs"] == manifest["files"]["proofs/proofs.ndjson"] and
            result["runtime"] == manifest["files"]["proofs/runtime.ndjson"], "wrong proofs")
    records, parent = read("records.json"), init["head"]
    require(len(records) == 5, "unexpected authorized frame count")
    for i, record in enumerate(records):
        require(record["parent"] == parent and encode(record["frame"]) == (data / f"f{i}.json").read_bytes(),
                "changed ledger record")
        parent = digest(record)
    require(parent == result["head"], "changed session head")
    test = read("c2.json")["tests"]
    require(records[2]["receipt"] == {"tests": dict(executed=test["executed"], scope=digest(test["tested"]))},
            "different test input")
    return {name: sha(data / name) for name in sorted(EVIDENCE)}


def check_proof(inputs, out, base, *, template=TEMPLATE, roots=ROOTS, managed=False, owner=False,
                external=False):
    """Regenerate from a fresh source copy. No compiler reads a user-supplied Lean file."""
    kernel = base / "kernel"
    kernel.mkdir()
    sources = verify_l1.sources()
    for name, expected in sources.items():
        if name.startswith("../"):
            continue
        target = kernel / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "kernel" / name, target)
        require(sha(target) == expected, "source changed during copy")
    shutil.copyfile(template, kernel / "Observed.lean")
    shutil.copytree(inputs, kernel / "data")
    require(sum((managed, owner, external)) <= 1, "conflicting proof profiles")
    structured = managed or owner or external
    changes = {} if structured else counterexamples(kernel)
    logs = out / "logs"
    logs.mkdir()

    def run(label, *cmd, stdin=None):
        log = logs / (label + ".log")
        with log.open("xb") as target:
            proc = subprocess.run(["lake", *cmd], cwd=kernel, stdin=stdin, stdout=target,
                                  stderr=subprocess.STDOUT, timeout=2400 if owner or external else 600)
        text = log.read_text()
        if proc.returncode:
            print(text[-2000:], file=sys.stderr)
            proc.check_returncode()
        return text

    target = "OwnerWitness" if owner else ("Managed" if managed else "Supervisor")
    module = "AgentGuard.L1.External.Bundle" if external else "AgentGuard.L1.Runtime." + target
    run("build", "build", module)
    flags = ["-j1", "-s", "131072"] if external else []
    text = run("observed", "env", "lean", *flags, "-o", ".lake/build/lib/lean/Observed.olean",
               str(kernel / "Observed.lean"))
    require("warning:" not in text, "unexpected Lean warning")
    run("fresh", "env", "leanchecker", "--fresh", "-v", "Observed")
    if external:
        print("Lean accepted four frozen transitions and the receiver issue record", flush=True)
    elif owner:
        print("Lean accepted the recorded owner handoff, test evidence and replies", flush=True)
    elif managed:
        print("Lean accepted all managed sessions, handoff and publication", flush=True)
    else:
        print("Lean accepted the deployment, 5 records, 12 byte-exact replies, file, export and Git blob", flush=True)
    path = out / "observation.ndjson"
    with path.open("xb") as dst, (logs / "export.log").open("xb") as err:
        subprocess.run(["lake", "env", "leanexport", "Observed", "--", *roots],
                       cwd=kernel, stdout=dst, stderr=err, check=True, timeout=600)
    info = verify_l1.inventory(path, set(roots))
    verify_l1.check_runtime(info)
    config = logs / "nanoda.json"
    save(config, dict(use_stdin=True, num_threads=1 if owner or external else 4, stack_size_bytes=134217728,
                      permitted_axioms=sorted(verify_l1.STANDARD), unpermitted_axiom_hard_error=True,
                      nat_extension=True, string_extension=True, print_success_message=True,
                      pp_to_stdout=True, pp_declars=roots))
    with path.open("rb") as src:
        report = run("nanoda", "env", "nanoda_bin", str(config), stdin=src)
    require(re.search(r"Checked [1-9][0-9]* declarations with no errors", report),
            "Nanoda did not report success")
    require("Lean default kernel accepts the solution" in
            run("leanchecker", "env", "leanchecker", "--from-export", str(path)),
            "leanchecker did not report success")
    # Escaped source packets can require more unfolding than Lean4Lean's
    # default per-reduction budget. Keep the same roots, axioms and checks.
    fuel = ["--config:lazyDelta=100000"] if managed else []
    if owner or external:
        # The longest recorded command contains both the sealed page and
        # test ticket. Increase reduction budgets only, with the same roots.
        fuel = ["--config:lazyDelta=300000", "--config:whnf=300000",
                "--config:whnfEager=300000", "--config:recDepth=150000"]
    require(re.search(r"checked [1-9][0-9]* declarations",
                      run("lean4lean", "env", "lean4lean", *fuel, "--import", str(path))),
            "Lean4Lean did not report success")
    require(sha(path) == info["sha256"] and verify_l1.sources() == sources, "proof or sources changed")
    print("Nanoda, leanchecker and Lean4Lean accepted the run proof", flush=True)
    if not structured:
        print("Six negative controls proved as separate theorems", flush=True)
    return dict(sources=sources, template=sha(kernel / "Observed.lean"), roots=roots,
                counterexamples=changes, proof=info)


def counterexamples(kernel):
    """Isolate the theorem check from the separate digest and receipt checks."""
    cases = [
        ("isolation", "boot.json", b'"anchor":true', b'"anchor":false'),
        ("reply", "r11.json", b'"spent":3', b'"spent":4'),
        ("frame", "f1.json", b'"version":0', b'"version":1'),
        ("tests", "c2.json", b'"executed":2', b'"executed":0'),
        ("content", "after.txt", b"reviewed", b"unexpected"),
        ("blob", "blob.txt", b"reviewed", b"unexpected"),
    ]
    (kernel / "changed").mkdir()
    result = {}
    for label, name, old, new in cases:
        original = (kernel / "data" / name).read_bytes()
        require(original.count(old) == 1, "invalid negative fixture")
        path = kernel / "changed" / label
        save(path, original.replace(old, new))
        result[label] = sha(path)
    return result


def run_proof(release, pin, out, *, replay=None, expected=None):
    require(out.is_absolute() and (not out.is_relative_to(ROOT) or out.is_relative_to(ROOT / "proxy/target")),
            "store evidence outside the checkout or under proxy/target")
    if replay:
        require(not out.is_relative_to(replay), "keep the supplied evidence unchanged")
    if release:
        require(not out.is_relative_to(release), "keep the measured installation unchanged")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    data = out / "data"
    data.mkdir()
    with tempfile.TemporaryDirectory(prefix="l1-observed-") as work:
        base = Path(work).resolve()
        if replay:
            receipt = replay / "evidence.json"
            require(sha(receipt) == expected, "untrusted evidence digest")
            meta = json.loads(receipt.read_bytes())
            require(meta["build"] == pin and meta["template"] == sha(TEMPLATE) and
                    meta["sources"] == verify_l1.sources(), "proof source or build mismatch")
            require(meta["proof"]["sha256"] == sha(replay / "observation.ndjson"),
                    "changed run proof")
            require(not (replay / "data").is_symlink() and bind(replay / "data", pin) == meta["inputs"],
                    "evidence changed")
            for name in EVIDENCE:
                shutil.copyfile(replay / "data" / name, data / name)
        else:
            capture(release, pin, data, base)
        inputs = bind(data, pin)
        details = check_proof(data, out, base)
        require(bind(data, pin) == inputs, "input changed during proof")
        save(out / "evidence.json", dict(build=pin, inputs=inputs, **details))
        final = sha(out / "evidence.json")
        if replay:
            require(final == expected, "regenerated proof disagrees with pinned evidence")
        print(f"Run evidence {final}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--release", type=Path, help="execute a new local fixture")
    source.add_argument("--replay", type=Path, help="regenerate from recorded data without a guest")
    parser.add_argument("--expect-build", required=True, help="independent deployment digest")
    parser.add_argument("--expect-evidence", help="independent evidence digest for --replay")
    parser.add_argument("--out", type=Path, required=True, help="new directory outside the checkout")
    args = parser.parse_args()
    if bool(args.replay) != bool(args.expect_evidence):
        parser.error("--replay and --expect-evidence must be specified together")
    run_proof(args.release and args.release.resolve(), args.expect_build, args.out.resolve(),
              replay=args.replay and args.replay.resolve(), expected=args.expect_evidence)


if __name__ == "__main__":
    main()
