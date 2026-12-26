"""Measured local release. An expected pin must come from the trusted operator."""
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import tempfile

from l1_managed.common import SANDBOX, digest, encode, ensure, measure, parse, sha, shape
from l1_managed.storage import (POLICY, POLICY_NAME, absolute, bounded, disjoint, fingerprint,
                                fresh, newdir, private)
from .channel import ask
from .selector import LINKED, Selector, link

PYTHON = Path(sys.executable).resolve(strict=True)
HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
ROOT = SCRIPTS.parent
GRADE = "authority-local"
SCHEMA = "agentcode/external/1"
LIMITS = dict(hostCompromise=False, verifiedExecutable=False, remotePublication=False)
DRIVER = ("l1_authority.py", "l1_managed/common.py", "l1_managed/storage.py",
          "l1_external/__init__.py", "l1_external/bundle.py", "l1_external/channel.py",
          "l1_external/selector.py", "l1_external/proposal.py", "l1_external/journal.py",
          "l1_external/receiver.py", "l1_external/service.py", "l1_external/contract.json",
          "l1_external/permit.s", "l1_external/guard.py", "l1_external/session.sb")
STEPS = b"ABRGCF\nPDS\nVXIQH\n"
ROUTES = (b"open .row\nclose .row\nselect .row\ndrain .row\nrotate .admin\nreview .admin\n"
          b"approve .admin\nclaim .admin\napplied .admin\n")
SUFFIXES = dict(row.split(" ") for row in ROUTES.decode("ascii").splitlines())
PROGRAMS = ("A", "B", "permit.dylib", "kernel.sb", "git.sb", "steps", "routes")
FILES = set(PROGRAMS) | {"driver/" + name for name in DRIVER}
CONTRACT = "driver/l1_external/contract.json"
MANIFEST = "release.json"


def check_grade(grade):
    ensure(grade == GRADE and sys.platform == "darwin" and platform.machine() == "arm64",
           "unsupported grade or platform")


def runtime(git):
    return {name: sha(path.read_bytes()) for name, path in
            (("python", PYTHON), ("sandbox", Path(SANDBOX)), ("git", git))}


def inputs():
    lean, proxy = ROOT / "kernel", ROOT / "proxy"
    paths = [ROOT / POLICY_NAME, SCRIPTS / "verify_l1.py", proxy / "Cargo.toml",
             proxy / "Cargo.lock", *(proxy / "src").rglob("*.rs"),
             lean / "lakefile.toml", lean / "lake-manifest.json", lean / "lean-toolchain",
             *lean.glob("*.lean"), *(lean / "AgentGuard").rglob("*.lean"),
             *(SCRIPTS / k for k in DRIVER),
             *(SCRIPTS / "l1_managed" / ("owner-" + name) for name in ("kernel.sb", "git.sb"))]
    return {str(p.relative_to(ROOT)): measure(p) for p in paths}


def build(dest, proofs):
    """Build on a trusted host. A failed proof export never produces an enrolled release."""
    dest, proofs = absolute(dest), absolute(proofs)
    disjoint(ROOT, dest, proofs)
    ensure(not os.path.lexists(dest) and not os.path.lexists(proofs), "fresh outputs required")
    before = inputs()
    ensure(before[POLICY_NAME] == POLICY, "wrong policy")
    env = {k: os.environ[k] for k in ("PATH", "HOME", "ELAN_HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR")
           if k in os.environ}
    env.update(CARGO_NET_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1", LC_ALL="C")
    registry = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve() / "registry/src"
    env["CARGO_ENCODED_RUSTFLAGS"] = f"--remap-path-prefix={registry}=/rust/registry"
    run = dict(timeout=3600, check=True, stdout=sys.stderr, stdin=subprocess.DEVNULL, env=env)
    git = absolute(subprocess.check_output(["/usr/bin/xcrun", "--find", "git"],
                                           text=True, timeout=30, env=env).strip())
    with tempfile.TemporaryDirectory(prefix="l1-authority-") as tmp:
        stage = Path(tmp).resolve()
        for name, pin in before.items():
            dest_file = stage / name
            dest_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            data = bounded(ROOT / name, 1024 * 1024)
            ensure(sha(data) == pin, "source changed during staging")
            fresh(dest_file, data)
        subprocess.run(["lake", "build", "agent-guard-external"], cwd=stage / "kernel", **run)
        subprocess.run([sys.executable, "-I", "-S", "-B", stage / "scripts/verify_l1.py",
                        "--export", proofs], cwd=stage, **run)
        subprocess.run(["cargo", "build", "--release", "--offline", "--locked", "--bin", "authority_vote"],
                       cwd=stage / "proxy", **run)
        sequence = subprocess.check_output(["lake", "env", "lean", "--run", "EmitExternal.lean", "--program"],
                                           cwd=stage / "kernel", env=env, timeout=120)
        ensure(sequence == STEPS, "unexpected authority steps")
        fresh(stage / "steps", sequence)
        ensure(bounded(proofs / "external-routes.log", 256) == ROUTES, "unexpected recording format")
        programs = {"A": stage / "kernel/.lake/build/bin/agent-guard-external",
                    "B": stage / "proxy/target/release/authority_vote",
                    "permit.dylib": link(stage, stage, env=env),
                    "steps": stage / "steps", "routes": proofs / "external-routes.log",
                    "kernel.sb": stage / "scripts/l1_managed/owner-kernel.sb",
                    "git.sb": stage / "scripts/l1_managed/owner-git.sb"}
        ensure(all(measure(stage / k) == v for k, v in before.items()) and before == inputs(),
               "release inputs changed")
        return install(dest, proofs, programs, git, digest(before))


def install(dest, proofs, programs, git, sources):
    import verify_l1
    ensure(parse(bounded(proofs / "sources.json")) == verify_l1.sources(), "proof source mismatch")
    rows = parse(bounded(proofs / "theorems.json"))
    ensure(rows == verify_l1.declarations(), "wrong proof inventory")
    proof = {}
    for key in ("proofs", "runtime"):
        expected = parse(bounded(proofs / ("inventory.json" if key == "proofs" else "runtime.json")))
        ensure(expected["sha256"] == measure(proofs / (key + ".ndjson")), "proof data changed")
        proof[key] = expected["sha256"]
    roots = [r["theorem"].removeprefix("AgentGuard.L1.Runtime.External.") for r in rows
             if r["theorem"].startswith("AgentGuard.L1.Runtime.External.")]
    contract = parse(bounded(HERE / "contract.json"))
    ensure(all(set(stage["roots"]) <= set(roots) for stage in contract["stages"].values()),
           "contract names an unchecked obligation")
    newdir(dest)
    for subdir in ("driver", "driver/l1_external", "driver/l1_managed"):
        newdir(dest / subdir)
    data = {**programs, **{"driver/" + k: SCRIPTS / k for k in DRIVER}}
    ensure(set(data) == FILES, "unexpected artifact")
    for name, path in data.items():
        fresh(dest / name, bounded(path, 64 * 1024 * 1024), 0o500 if name in ("A", "B") else 0o400)
    manifest = dict(schema=SCHEMA, grade=GRADE, guarantees=LIMITS, sources=sources,
                    files={n: measure(dest / n) for n in FILES}, git=str(git), tools=runtime(git),
                    proofs=proof, roots=len(roots))
    fresh(dest / MANIFEST, encode(manifest))
    return Release(dest, digest(manifest), GRADE).status()


class Release:
    def __init__(self, path, pin, grade):
        check_grade(grade)
        self.ports = None
        self.path = absolute(path)
        self.identity = private(self.path)
        self.pin = fingerprint(pin)
        buf = bounded(self.path / MANIFEST)
        ensure(sha(buf) == self.pin, "untrusted release")
        m = self.m = parse(buf)
        shape(m, "schema", "grade", "guarantees", "sources", "files", "git", "tools", "proofs", "roots")
        ensure(m["schema"] == SCHEMA and m["grade"] == GRADE and encode(m["guarantees"]) == encode(LIMITS)
               and set(m["files"]) == FILES and m["files"]["A"] != m["files"]["B"]
               and m["files"]["permit.dylib"] == LINKED, "invalid manifest")
        self.git = absolute(m["git"])
        self.tools = digest(m["tools"])
        self.deps = fingerprint(m["sources"])
        self.check()
        contract = parse(bounded(self.checked(CONTRACT)))
        shape(contract, "schema", "grade", "guarantees", "usesTrustedHost", "stages", "edges", "externalEgress")
        ensure(contract["grade"] == GRADE and contract["schema"] == SCHEMA
               and contract["usesTrustedHost"] is True and contract["externalEgress"] == []
               and encode(contract["guarantees"]) == encode(LIMITS)
               and set(contract["stages"]) == {f"L1.{i}" for i in range(23, 29)}, "invalid contract")
        control = encode(["control-1", grade, contract["edges"]])
        ensure(ask(self, "A", "preflight", control) == b"ok", "control graph refused")
        steps = bounded(self.checked("steps"), 64)
        ensure(steps == STEPS and bounded(self.checked("routes"), 256) == ROUTES,
               "wrong executable sequence or route table")
        self.slot, self.reply, self.publish = steps.decode("ascii").splitlines()
        self.selector = Selector(self.checked("permit.dylib"))

    def checked(self, name):
        p = self.path / name
        info = p.lstat()
        mode = 0o500 if name in ("A", "B") else 0o400
        ensure(stat.S_IMODE(info.st_mode) == mode and info.st_uid == os.geteuid()
               and measure(p) == self.m["files"][name], "release changed")
        return p

    def check(self):
        ensure(private(self.path) == self.identity and measure(self.path / MANIFEST) == self.pin
               and runtime(self.git) == self.m["tools"], "startup identity changed")
        for d in ("", "driver", "driver/l1_external", "driver/l1_managed"):
            folder = self.path / d
            private(folder)
            names = {path.relative_to(folder).parts[0] for k in FILES | {MANIFEST}
                     if (path := self.path / k).is_relative_to(folder)}
            ensure(set(os.listdir(folder)) == names, "unexpected release files")
        for k in FILES:
            self.checked(k)
        for k in DRIVER:
            ensure(measure(SCRIPTS / k) == self.m["files"]["driver/" + k], "unexpected launcher")

    def status(self):
        return dict(grade=GRADE, usesTrustedHost=True, guarantees=LIMITS, build=self.pin,
                    proofs=self.m["proofs"], roots=self.m["roots"])
