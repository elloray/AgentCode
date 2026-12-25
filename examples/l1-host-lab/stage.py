"""Materialize the lab in a new directory. No edits to the reviewed checkout."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

KIT = Path(__file__).resolve().parent
DEPLOY = "7940e38d8bc8dad849f5129a9c1ff0de926df2620a5de6425fdef1cf13467268"
BASE = "6243fa3e36f3ac47284498833d78d51d6c39cd80f8483c54bde2e5ac3d4ff770"
PATCH = "3b9808881c0d1fd36a6d868ff9f3d8af9d642ce455d456fdf6a5939084ca708e"
STAGED = "2a9f319314942b9b2c72783aaff8cf4b137009cefdfab423d5a5bccd47583aa4"
SUITE = "a425cc1bedce61765f42040c8f1fda391261f31f27441e64359eece49421300a"


def checked(path, expected):
    data = path.read_bytes()
    if path.resolve(strict=True) != path or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"baseline mismatch in {path.name}")
    return data


def inventory(deploy, directory, expected):
    table = deploy.inputs(directory)
    raw = json.dumps(table, sort_keys=True, indent=2) + "\n"
    if hashlib.sha256(raw.encode()).hexdigest() != expected:
        raise ValueError("unexpected inputs, use the matching archived source")
    return table


def stage(root, dest):
    if dest.is_relative_to(root) or dest.is_relative_to(KIT):
        raise ValueError("choose a new path outside both source and example")
    sys.dont_write_bytecode = True
    launcher = root / "scripts/l1_deploy.py"
    checked(launcher, DEPLOY)
    spec = importlib.util.spec_from_file_location("baseline_l1", launcher)
    deploy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(deploy)
    inputs = inventory(deploy, root, BASE)
    patch = checked(KIT / "overlay.patch", PATCH)
    dest.mkdir(mode=0o700, exist_ok=False)
    for name, digest in {**inputs, "scripts/l1_runtime_acceptance.py":SUITE}.items():
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as file:
            file.write(checked(root / name, digest))
    for src, dst in [("Client.lean", "kernel/AgentGuard/L1/Runtime/Client.lean"),
                     ("Topology.lean", "kernel/AgentGuard/L1/Runtime/Topology.lean"),
                     ("client.rs", "proxy/src/deployment/ledger/client.rs")]:
        with (dest / dst).open("xb") as file:
            file.write((KIT / src).read_bytes())
    subprocess.run(["/usr/bin/git", "apply", "--no-index", "--unidiff-zero", "--whitespace=error-all"],
                   cwd=dest, input=patch, check=True, env={"PATH":"/usr/bin:/bin", "LC_ALL":"C",
                   "GIT_CONFIG_NOSYSTEM":"1", "GIT_CONFIG_GLOBAL":"/dev/null"})
    inventory(deploy, dest, STAGED)
    inventory(deploy, root, BASE)
    print(json.dumps({"base":BASE, "staged":STAGED}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    a = parser.parse_args()
    stage(a.source.resolve(strict=True), a.dest.resolve())
