"""Replay a lab's four commits through Lean, then check the concrete proof offline."""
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
from fixture import KIT, KEY, OLD, NEW, parse, compact, require

ROOTS = ["AgentGuard.L1.Runtime.ClientRun." + name for name in
         ("boots", "replies_match", "ledger_matches", "export_matches",
          "altered_port", "altered_client", "substituted_admin", "invalid_test")]


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(x):
    return hashlib.sha256(compact(x).encode()).hexdigest()


def capture(source, release, pin, host, data, deploy):
    deploy.verify(release, pin)
    ledger = parse((host / "managed/ledger.json").read_bytes())
    genesis = ledger["genesis"]
    setup = genesis["setup"]
    records = ledger["records"]
    require(genesis["build"] == pin and len(records) == 4, "wrong ledger")
    parent = digest(genesis)
    for record in records:
        require(record["parent"] == parent, "broken chain")
        parent = digest(record)
    require(parse((host / "anchor/HEAD").read_bytes()) == {"ready":{"head":parent}}, "head mismatch")
    requests = [parse(line) for line in (host / "exchange.ndjson").read_bytes().splitlines()]
    accepted = [item for item in requests if item["reply"]["ok"]]
    require(len(accepted) == 4, "commit count")
    for field, path in [("before","unmanaged"), ("after","managed/live"), ("exported","export")]:
        (data / field).write_bytes((host / path / KEY).read_bytes())
    (data / "epoch").write_text(setup["epoch"])
    require((data / "before").read_text() == OLD and (data / "after").read_text() == NEW, "wrong fixture")
    m = parse((release / "manifest.json").read_bytes())
    f = m["files"]
    approved = dict(build=pin, kernel=f["agent-guard-kernel"], supervisor=f["agents-lean"],
                    worker=f["agent-guard-worker"], policy=m["policy"], program=m["program"],
                    proofs=f["proofs/proofs.ndjson"], git=m["git_sha256"], curl=m["curl_sha256"],
                    python=m["python_sha256"], suite=f["checks/test_l1.py"],
                    platform=m["os_build"] + "/" + m["arch"])
    measured = {k:deploy.sha(path) for k,path in {
        "build":release / "manifest.json", "kernel":release / "agent-guard-kernel",
        "worker":release / "agent-guard-worker", "supervisor":release / "agents-lean",
        "policy":host / "unmanaged/AGENT-PROTOCOL.md", "git":Path(m["git"]),
        "curl":Path("/usr/bin/curl"), "python":Path(m["python"]),
        "suite":release / "checks/test_l1.py", "proofs":release / "proofs/proofs.ndjson",
        "program":source / "proxy/src/deployment/ledger/program.rs"}.items()}
    measured["platform"] = approved["platform"]
    # This measurement concerns the original JS worker only. It cannot certify the peer.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        sock.listen()
        cmd = [release / "agent-guard-worker", host / "managed/ledger.json", host / "anchor/HEAD",
               str(sock.getsockname()[1]), host / "managed/live" / KEY, release / "manifest.json",
               release / "agent-guard-kernel"]
        report = parse(subprocess.check_output(cmd, input=b"", stderr=subprocess.DEVNULL,
                                               env={"JSC_useJIT":"0"}, timeout=10))
        sock.setblocking(False)
        try:
            peer, _ = sock.accept()
        except BlockingIOError:
            pass
        else:
            peer.close()
            raise RuntimeError("JS worker reached network")
    files = setup["files"]
    opening = wire(dict(setup=setup, observed=files, approved=approved, measured=measured, isolation=report))
    (data / "boot").write_text(opening + "\n")
    lines = [opening]
    for i, record in enumerate(records):
        frame = record["frame"]
        require(frame["port"] == 0, "unexpected port")
        (data / f"f{i}").write_text(compact(frame))
        offer = dict(cmd="prepare", frame=frame, observed=files)
        raw = accepted[i]["packet"]
        message = wire([0, raw, wire(offer)])
        (data / f"p{i}").write_text(message + "\n")
        if i == 1:
            (data / "wrongPort").write_text(wire([1, raw, wire(offer)]))
            (data / "wrongClient").write_text(wire([0, accepted[0]["packet"], wire(offer)]))
            admin = dict(offer, frame=dict(frame, source={"approval":"main"}))
            (data / "wrongSource").write_text(wire([0, raw, wire(admin)]))
            files = [dict(key=KEY, version=1, text=NEW)]
        receipt = dict(cmd="confirm", frame=frame, observed=files)
        if i == 2:
            suite = record["receipt"]["tests"]
            require(suite["scope"] == digest(files) and suite["executed"] > 0, "wrong test scope")
            receipt["tests"] = dict(exit=0, executed=suite["executed"], tested=files)
            (data / "wrongTest").write_text(wire(dict(receipt,tests=dict(receipt["tests"],executed=0))))
        (data / f"c{i}").write_text(wire(receipt) + "\n")
        lines.extend(["client " + message, wire(receipt)])
    result = subprocess.check_output([release / "agent-guard-kernel","--l1-runtime"], cwd="/",
                                     env=deploy.RUNTIME_ENV, input=("\n".join(lines)+"\n").encode(),timeout=30)
    replies = result.split(b"\n")
    require(len(replies) == 10 and not replies[-1], "replay truncated")
    for i, reply in enumerate(replies[:-1]):
        (data / f"r{i}").write_bytes(reply + b"\n")
    deploy.verify(release, pin)


def prove(source, data, out, deploy, audit):
    with tempfile.TemporaryDirectory(prefix="l1-host-proof-") as tmp:
        kernel = Path(tmp).resolve()/"kernel"
        for name, expected in audit.sources().items():
            if name.startswith("../"):
                continue
            dst = kernel / name
            dst.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(source / "kernel" / name, dst)
            require(deploy.sha(dst) == expected, "source changed")
        shutil.copyfile(KIT/"Observed.lean.in", kernel/"Observed.lean")
        shutil.copytree(data,kernel/"data")
        def run(name, *args, stdin=None):
            path = out / (name + ".log")
            with path.open("xb") as w:
                proc = subprocess.run(["lake", *args], cwd=kernel, stdin=stdin,
                                      stdout=w, stderr=subprocess.STDOUT, timeout=600)
            if proc.returncode:
                print(path.read_text()[-1600:],file=sys.stderr)
                proc.check_returncode()
            return path.read_text()
        run("build","build","AgentGuard.L1.Runtime.Client")
        text = run("observed","env","lean","-o",".lake/build/lib/lean/Observed.olean",str(kernel/"Observed.lean"))
        require("warning:" not in text, "unexpected proof warning")
        run("fresh","env","leanchecker","--fresh","-v","Observed")
        proof = out / "observed.ndjson"
        with proof.open("xb") as dest, (out/"export.log").open("xb") as err:
            subprocess.run(["lake","env","leanexport","Observed","--",*ROOTS],cwd=kernel,stdout=dest,
                           stderr=err,check=True,timeout=600)
        meta = audit.inventory(proof,set(ROOTS))
        audit.check_runtime(meta)
        cfg = out/"nanoda.json"
        cfg.write_text(compact(dict(use_stdin=True,num_threads=4,stack_size_bytes=134217728,
            permitted_axioms=sorted(audit.STANDARD),unpermitted_axiom_hard_error=True,
            nat_extension=True,string_extension=True,print_success_message=True,pp_to_stdout=True,
            pp_declars=ROOTS)))
        with proof.open("rb") as stream:
            report = run("nanoda","env","nanoda_bin",str(cfg),stdin=stream)
        require(re.search(r"Checked [1-9][0-9]* declarations with no errors",report),"nanoda")
        require("Lean default kernel accepts the solution" in
                run("leanchecker","env","leanchecker","--from-export",str(proof)),"leanchecker")
        require(re.search(r"checked [1-9][0-9]* declarations",
                run("lean4lean","env","lean4lean","--import",str(proof))),"lean4lean")
        require(deploy.sha(proof)==meta["sha256"], "proof changed")
        return {"roots":ROOTS, "proof":meta, "template":deploy.sha(KIT/"Observed.lean.in"),
                "data":{f.name:deploy.sha(f) for f in sorted(data.iterdir())}}


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("source","release","host","out"):
        parser.add_argument("--"+name,type=lambda s:Path(s).resolve(),required=True)
    parser.add_argument("--pin",required=True)
    args=parser.parse_args()
    args.out.mkdir(mode=0o700,exist_ok=False)
    data=args.out/"data"
    data.mkdir()
    sys.path.insert(0,str(args.source/"scripts"))
    import l1_deploy
    import verify_l1
    capture(args.source,args.release,args.pin,args.host,data,l1_deploy)
    meta=prove(args.source,data,args.out,l1_deploy,verify_l1)
    (args.out/"summary.json").write_text(json.dumps(meta,indent=2)+"\n")
    print(compact({"accepted":["nanoda","leanchecker","lean4lean"],"proof":meta["proof"]}))
