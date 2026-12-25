"""Run only disposable, offline host fixtures from a fresh staged source."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

KIT = Path(__file__).resolve().parent


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file,"sha256").hexdigest()


def run(args):
    source, cli, out = args.source.resolve(strict=True), args.codex.resolve(strict=True), args.out.resolve()
    if out.is_relative_to(source) or out.is_relative_to(KIT) or \
            (args.release and out.is_relative_to(args.release.resolve())):
        raise ValueError("use a new path outside the installation and source tree")
    os.umask(0o077)
    out.mkdir(mode=0o700, exist_ok=False)
    staged = out / "source"
    env = {k:os.environ[k] for k in ("PATH","HOME","ELAN_HOME","CARGO_HOME","RUSTUP_HOME","TMPDIR")
           if k in os.environ}
    env.update(CARGO_NET_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1", LC_ALL="C")
    summary = {"codexSha256":digest(cli), "vimSha256":digest(Path("/usr/bin/vim")),
               "nodeSha256":digest(Path(shutil.which("node"))), "cases":{}}

    def check(label, *cmd, wait=180, result=True):
        print(f"Running {label}", flush=True)
        started = time.monotonic()
        path = out / (label + ".log")
        with path.open("xb") as stdout, (out / (label + ".stderr")).open("xb") as stderr:
            p = subprocess.run([sys.executable,"-B",*cmd], cwd=out, env=env, stdin=subprocess.DEVNULL,
                               stdout=stdout, stderr=stderr, timeout=wait)
        if p.returncode:
            raise RuntimeError(f"{label} failed, see {path} and {label}.stderr")
        info = json.loads(path.read_text()) if result else {"ok":True}
        summary["cases"][label] = {"elapsed":round(time.monotonic()-started,2), "result":info}
        return info

    check("stage","-I",KIT/"stage.py","--source",source,"--dest",staged)
    tool = staged / "scripts/l1_deploy.py"
    if args.release:
        release, pin = args.release.resolve(strict=True), args.pin
    else:
        release = out / "release"
        pin = check("build",tool,"build","--release",release,wait=3600)["build"]
    summary["build"] = pin
    flags = ["--release",release,"--expect-build",pin]
    check("verify",tool,"verify",*flags,*([] if args.quick else ["--replay"]),wait=2000)
    common = ["--source",staged,"--release",release,"--pin",pin]
    for name in ("codex_lab","control_probe","vim_lab","handoff","provider_lab","negative"):
        extra = ["--codex",cli] if name in ("codex_lab","control_probe","handoff") else []
        check(name,KIT/(name+".py"),*common,"--out",out/name,*extra)
    if not args.quick:
        check("regression",staged/"scripts/l1_runtime_acceptance.py",*flags,
              "--out",out/"deployment",wait=600,result=False)
        for name in ("codex","vim"):
            check(name+"_proof",KIT/"observe.py",*common,"--host",out/(name+"_lab")/"host",
                  "--out",out/(name+"_proof"),wait=1800)
        handoff = KIT / "handoff-proof"
        check("handoff_proof", "-I", handoff / "check.py", "--source", source,
              "--host", out / "handoff/host", "--expect-build", pin,
              "--out", out / "handoff_proof", wait=1800)
        check("handoff_controls", "-I", handoff / "negative.py", "--source", source,
              "--data", out / "handoff_proof/data", "--out", out / "handoff_controls",
              wait=1200, result=False)
    summary["mode"] = "fixtures-only" if args.quick else "complete"
    (out/"results.json").write_text(json.dumps(summary,indent=2,ensure_ascii=False)+"\n")
    print(f"PASS {summary['mode']} {pin}",flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source","out","codex"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--pin")
    parser.add_argument("--quick", action="store_true", help="omit proof replays and deployment regression")
    args = parser.parse_args()
    if bool(args.pin) != bool(args.release):
        parser.error("--release and --pin must be used together")
    run(args)
