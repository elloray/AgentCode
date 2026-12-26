#!/usr/bin/env python3
"""Build a closed L1 installation or check its independent pin before exec.

This launcher and the reviewed source checkout are operator-controlled.
Never accept a pin from a guest or read one from the installation itself.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
POLICY = "7fe8de6c58238bef5c704278147a9850d9453a836168ea563f8d3d6339531b7a"
PROOFS = ("proofs.ndjson", "inventory.json", "runtime.ndjson", "runtime.json",
          "sources.json", "theorems.json", "roots.txt")
INVENTORY = ("agents-lean", "agent-guard-kernel", "agent-guard-worker", "inputs.json",
             "checks/test_l1.py",
             *("proofs/" + name for name in PROOFS))
RUNTIME_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"not a unique regular file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, data):
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, sort_keys=True, indent=2)
        file.write("\n")


def inputs(root):
    paths = ["AGENT-PROTOCOL.md", "kernel/lakefile.toml", "kernel/lean-toolchain",
             "proxy/Cargo.toml", "proxy/Cargo.lock", "proxy/worker/isolated.c",
             "scripts/l1_deploy.py", "scripts/verify_l1.py", "scripts/l1_suite.py",
             "scripts/l1_kernel_acceptance.py", "scripts/l1_managed/owner-layout.json",
             "scripts/l1_managed/owner-contract.json", "scripts/l1_managed/owner-bootstrap.sb",
             "scripts/l1_managed/owner-kernel.sb", "scripts/l1_managed/owner-git.sb",
             "scripts/l1_managed/owner-service.sb",
             "scripts/l1_managed/case.py",
             "scripts/l1_managed/test.sb", "scripts/l1_managed/clangd.sb"]
    for pattern in ("kernel/*.lean", "kernel/AgentGuard/**/*.lean", "proxy/src/**/*.rs"):
        paths.extend(str(p.relative_to(root)) for p in root.glob(pattern))
    result = {}
    for key in sorted(paths):
        path = root / key
        require(path.resolve(strict=True) == path, f"alias in source tree: {key}")
        result[key] = sha(path)
    require(result["AGENT-PROTOCOL.md"] == POLICY, "unreviewed policy")
    return result


def system(*cmd):
    return subprocess.check_output(cmd, env=RUNTIME_ENV, cwd="/", text=True, timeout=30).strip()


def manifest(release):
    require(sys.platform == "darwin", "no supported confinement worker on this host")
    git = Path(system("/usr/bin/xcrun", "--find", "git")).resolve(strict=True)
    python = Path(system("/usr/bin/xcrun", "--find", "python3")).resolve(strict=True)
    require(all(p.is_relative_to("/Applications") or p.is_relative_to("/Library/Developer")
                for p in (git,python)),
            "expected the selected Apple developer tools")
    for item in INVENTORY:
        require((release / item).resolve(strict=True) == release / item, "alias inside release")
    return {
        "schema": "agents-lean/l1-1", "os_build": system("/usr/bin/sw_vers", "-buildVersion"),
        "arch": {"arm64": "aarch64", "x86_64": "x86_64"}[platform.machine()],
        "policy": POLICY, "git": str(git), "git_sha256": sha(git),
        "program": sha(ROOT / "proxy/src/deployment/ledger/program.rs"),
        "python": str(python), "python_sha256": sha(python),
        "curl_sha256": sha(Path("/usr/bin/curl")), "files": {p: sha(release / p) for p in INVENTORY},
    }


def run(cmd, cwd, env, log):
    with log.open("xb") as stream:
        result = subprocess.run(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=subprocess.STDOUT, timeout=1200)
    if result.returncode:
        print(log.read_text(errors="replace")[-4000:], file=sys.stderr)
        result.check_returncode()


def build(release):
    require(sys.platform == "darwin", "no supported confinement worker on this host")
    require(not release.is_relative_to(ROOT), "build outside the workspace")
    before = inputs(ROOT)
    release.mkdir(mode=0o700, parents=False, exist_ok=False)
    logs = release / "logs"
    logs.mkdir()
    env = {k: os.environ[k] for k in ("PATH", "HOME", "ELAN_HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR")
           if k in os.environ}
    env.update(CARGO_NET_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1", LC_ALL="C", RUST_TEST_THREADS="1")
    # Rust panic locations can embed a dependency's absolute source path.
    # Remap Cargo's source tree before measuring the executable.
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    registry = cargo_home / "registry" / "src"
    rustflags = f"--remap-path-prefix={registry}=/rust/registry"
    with tempfile.TemporaryDirectory(prefix="l1-clean-build-") as tmp:
        base = Path(tmp).resolve()
        for name in before:
            (base / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, base / name)
        require(inputs(base) == before, "source changed during staging")
        print("Building the measured kernel, supervisor and isolation worker", file=sys.stderr, flush=True)
        run(["lake", "build", "agent-guard-l1"], base / "kernel", env, logs / "kernel.log")
        run([sys.executable, "-B", "scripts/l1_kernel_acceptance.py", "--kernel",
             "kernel/.lake/build/bin/agent-guard-l1"], base, env, logs / "kernel-requests.log")
        run(["cargo", "build", "--release", "--offline", "--locked"], base / "proxy",
            dict(env, AGENTCODE_L1_DISTRIBUTION="1", CARGO_ENCODED_RUSTFLAGS=rustflags),
            logs / "proxy.log")
        run(["cargo", "test", "--offline", "--locked"], base / "proxy", env, logs / "rust-tests.log")
        run(["/usr/bin/clang", "-O2", "-Wall", "-Wextra", "-Werror", "proxy/worker/isolated.c",
             "-framework", "JavaScriptCore", "-o", str(release / "agent-guard-worker")],
            base, env, logs / "worker.log")
        print("Auditing the axiom closure and replaying the export", file=sys.stderr, flush=True)
        run([sys.executable, "-B", "scripts/verify_l1.py", "--export", str(base / "checked")],
            base, env, logs / "proofs.log")
        (release / "proofs").mkdir()
        for name in PROOFS:
            shutil.copyfile(base / "checked" / name, release / "proofs" / name)
        for log in (base / "checked").glob("*.log"):
            shutil.copyfile(log, logs / ("proof-" + log.name))
        shutil.copyfile(base / "kernel/.lake/build/bin/agent-guard-l1", release / "agent-guard-kernel")
        shutil.copyfile(base / "proxy/target/release/agent-guard-proxy", release / "agents-lean")
        (release / "checks").mkdir(mode=0o700)
        shutil.copyfile(base / "scripts/l1_suite.py", release / "checks/test_l1.py")
        require(inputs(base) == before == inputs(ROOT), "build inputs changed during verification")
        for name in INVENTORY[:3]:
            binary = (release / name).read_bytes()
            for source in (Path.home(), registry, base):
                require(os.fsencode(source) + b"/" not in binary, f"local build path in {name}")
            (release / name).chmod(0o500)
        write(release / "inputs.json", before)
        write(release / "manifest.json", manifest(release))
    pin = sha(release / "manifest.json")
    verify(release, pin)
    smoke_test(release, pin, logs)
    return pin


def smoke_test(release, pin, logs):
    """Run a real isolated guest before returning a releasable digest."""
    with tempfile.TemporaryDirectory(prefix="l1-boot-") as tmp:
        base = Path(tmp).resolve()
        workspace = base / "source"
        workspace.mkdir()
        shutil.copyfile(ROOT / "AGENT-PROTOCOL.md", workspace / "AGENT-PROTOCOL.md")
        (workspace / "note.txt").write_text("v0")
        write(base / "fixture.json", dict(files=["note.txt"], artifact="note.txt", hosts=[],
              branches=[], checks=[dict(key="note.txt", expected="v1")]))
        (base / "probe.js").write_text("""(() => {
          const actions = [{op:"read",key:"note.txt"},
            {op:"edit",key:"note.txt",version:0,text:"v1"},{op:"test"},{op:"stop"}];
          return ({head,reply}) => {
            if (!reply.ok) throw Error("failed");
            return {head, action:actions.shift()};
          };
        })()""")

        def invoke(op, *args):
            cmd = [release / "agents-lean", "l1", op, "--expect-build", pin,
                   "--store", base / "store", "--anchor", base / "anchor", *args]
            row = json.loads(subprocess.check_output(cmd, env=RUNTIME_ENV, cwd="/", timeout=45))
            write(logs / ("probe-" + op + ".json"), row)
            return row

        init = invoke("init", "--workspace", workspace, "--config", base / "fixture.json")
        result = invoke("run", "--expect-head", init["head"], "--agent", base / "probe.js")
        check = invoke("verify", "--require-stopped", "--expect-head", result["head"])
        require(result == check and check["spent"] == 2 and check["revision"] == 4
                and check["stopped"] and (base / "store/live/note.txt").read_text() == "v1"
                and (workspace / "note.txt").read_text() == "v0", "installed guest probe failed")


def verify(release, pin, replay=False):
    require(len(pin) == 64 and pin == sha(release / "manifest.json"), "independent build pin mismatch")
    expected = json.loads((release / "manifest.json").read_bytes())
    require(manifest(release) == expected, "measurement mismatch (platform, executables or proofs)")
    sources = json.loads((release / "inputs.json").read_bytes())
    require(inputs(ROOT) == sources, "current reviewed source differs from measured build")
    require(expected["files"]["checks/test_l1.py"] == sources["scripts/l1_suite.py"],
            "unexpected host tests")
    lean = json.loads((release / "proofs/sources.json").read_bytes())
    expected_sources = {p[7:]: value for p, value in sources.items() if p.startswith("kernel/")}
    driver = "proxy/src/deployment/ledger/program.rs"
    expected_sources["../" + driver] = sources[driver]
    selector = "proxy/src/deployment/owner/program.rs"
    expected_sources["../" + selector] = sources[selector]
    tools = "proxy/src/deployment/owner/tool_ops.rs"
    expected_sources["../" + tools] = sources[tools]
    require(lean == expected_sources,
            "proof sources differ from build inputs")
    proof_hash = expected["files"]["proofs/proofs.ndjson"]
    info = json.loads((release / "proofs/inventory.json").read_bytes())
    require(info["sha256"] == proof_hash and info["roots"] ==
            len((release / "proofs/roots.txt").read_text().splitlines()), "inconsistent proof inventory")
    runtime_hash = expected["files"]["proofs/runtime.ndjson"]
    runtime = json.loads((release / "proofs/runtime.json").read_bytes())
    roots = (release / "proofs/roots.txt").read_text().splitlines()
    require(runtime["sha256"] == runtime_hash and runtime["roots"] ==
            sum(n.startswith("AgentGuard.L1.Runtime.") for n in roots), "inconsistent runtime inventory")
    if replay:
        subprocess.run([sys.executable, "-B", str(ROOT / "scripts/verify_l1.py"),
                        "--replay", str(release / "proofs"), "--expect-sha256", proof_hash,
                        "--expect-runtime-sha256", runtime_hash],
                       check=True, stdout=sys.stderr, cwd=ROOT, timeout=1800)
        require(manifest(release) == expected and pin == sha(release / "manifest.json"),
                "installation changed during replay")
    return {"build": pin, "proofs": proof_hash, "roots": info["roots"],
            "runtime": runtime_hash, "runtime_roots": runtime["roots"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("build", "verify", "exec"):
        mode = sub.add_parser(name)
        mode.add_argument("--release", required=True, type=Path)
        if name != "build":
            mode.add_argument("--expect-build", required=True)
        if name == "verify":
            mode.add_argument("--replay", action="store_true")
        if name == "exec":
            mode.add_argument(
                "operation",
                choices=(
                    "init", "run", "client", "serve", "verify",
                    "export", "finalize", "approve", "check-topology",
                ),
            )
            mode.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require(not args.release.is_symlink(), "release root must not be a link")
    path = args.release.resolve()
    pin = build(path) if args.command == "build" else args.expect_build
    result = verify(path, pin, getattr(args, "replay", False))
    if args.command == "exec":
        exe = str(path / "agents-lean")
        os.execve(exe, [exe, "l1", args.operation, "--expect-build", pin, *args.args], RUNTIME_ENV)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError, KeyError) as error:
        sys.exit(f"L1 deployment refused: {error}")
