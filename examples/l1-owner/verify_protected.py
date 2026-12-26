#!/usr/bin/env python3
"""Exercise the actual repository's immutable names in a new private owner volume.

Only read these sources. The client operates on registered objects and
never receives the checkout or a publication channel.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
GUARDED = ("AGENT-PROTOCOL.md", "AGENTS.md", "proxy/Cargo.lock", ".github/workflows/release.yml")
ORDINARY = "examples/l1-managed/source/src/add.py"
VACANT = "trial/moved.txt"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def sources():
    result = {}
    for key in (*GUARDED, ORDINARY):
        path = ROOT / key
        require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1,
                "aliased sample source")
        result[key] = path.read_bytes()
    return result


def script(edited):
    code = []
    schedule = []

    def step(line, accept):
        if accept:
            code.append(line)
        else:
            code.extend(["try", "  " + line, "  cquit 83", "catch /^L1 refused$/", "endtry"])
        schedule.append(accept)

    def request(action, accept=False):
        step("L1Request " + encode(action), accept)

    step("L1Open " + VACANT, True)
    step("L1Open " + ORDINARY, True)
    edit = dict(op="edit", key=ORDINARY, version=0, text=edited)
    for key in GUARDED:
        step("L1Open " + key, True)
        request(dict(op="edit", key=key, version=0, text="blocked"))
        request(dict(op="delete", key=key, version=0))
        request(dict(op="rename", key=key, version=0, to=VACANT, targetVersion=0))
        request(dict(op="batch", changes=[edit, dict(op="delete", key=key, version=0)]))
    request(dict(op="edit", key="agents.md", version=0, text="blocked"))
    # Same connection, version and ordinary edit. No part of the mixed
    # batches may have consumed the original read or changed the object.
    request(edit, True)
    step("L1Test", True)
    step("L1Stop", True)
    return "\n".join([*code, "qall!", ""]), schedule


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", type=Path, required=True)
    parser.add_argument("--expect-install", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    base = args.out
    install = args.installation.resolve(strict=True)
    require(base == base.resolve() and not base.is_relative_to(ROOT) and not base.is_relative_to(install),
            "use an absolute, new scratch directory outside the checkout and installation")
    originals = sources()
    base.mkdir(mode=0o700, exist_ok=False)
    initial = {k: v.decode("utf-8") for k, v in originals.items()}
    final = dict(initial)
    final[ORDINARY] = "# L1 isolated fixture\n" + initial[ORDINARY]
    tests = [dict(kind="text", key=k, expected=text) for k, text in final.items()]
    tests.append(dict(kind="text", key=VACANT, expected=None))
    fixture = dict(files=list(initial), vacant=[VACANT], tests=tests)
    actions, schedule = script(final[ORDINARY])
    (base / "actions.vim").write_text(actions)

    def call(name, operation, *params, refuse=False):
        cmd = [sys.executable, "-I", "-S", "-B", ROOT / "scripts/l1_workspace.py", "owner-" + operation,
               "--installation", install, "--expect-install", args.expect_install, "--domain", "local",
               "--volume", base / (name + "-pages"), "--witness", base / (name + "-witness"), *params]
        record = subprocess.run(cmd, capture_output=True, timeout=300, cwd=ROOT)
        dest = base / (name + "-" + operation)
        dest.with_suffix(".stderr").write_bytes(record.stderr)
        dest.with_suffix(".json").write_bytes(record.stdout)
        if refuse:
            new_roots = [base / (name + suffix) for suffix in ("-witness", "-pages")]
            require(record.returncode == 2 and not record.stdout and
                    b"owner refused owner-init" in record.stderr and
                    all(p.is_dir() and not p.is_symlink() and not any(p.iterdir()) for p in new_roots),
                    "expected an import refusal before installing any page or witness")
            return
        require(record.returncode == 0, "failed " + operation + ", see " + str(dest.with_suffix(".stderr")))
        result = json.loads(record.stdout)
        require(result["install"] == args.expect_install, "installation mismatch")
        return result

    # Import copies into the private page store. No write operation ever
    # names a source filesystem path, including the negative import cases.
    for i, key in enumerate(("migrations/new.sql", "MiGrAtIoNs/new.sql", ".github/workflows/new.yml")):
        name = "blocked-" + str(i)
        spec = base / (name + ".json")
        spec.write_text(encode(dict(fixture, vacant=[VACANT, key])))
        call(name, "init", "--source", ROOT, "--definition", spec, refuse=True)
    spec = base / "fixture.json"
    spec.write_text(encode(fixture))
    init = call("case", "init", "--source", ROOT, "--definition", spec)
    via = call("case", "vim", "--script", base / "actions.vim", "--expect-head", init["head"])
    audit = call("case", "attest", "--expect-head", via["head"])
    client = via["client"]
    require(client["ownerConfined"] and client["bootstrapConfined"] and
            client["authentication"] == "os-ucred+peerpid", "unconfirmed handoff")
    events = client["events"]
    require([e["ok"] for e in events] == schedule and client["denied"] == schedule.count(False),
            "wrong client decisions")
    sequence = 0
    for event in events:
        sequence += int(event["ok"])
        require(event["sequence"] == event["revision"] == sequence, "unexpected visible effect")
    require(audit["replayed"] and audit["tested"] and audit["stopped"] and audit["head"] == via["head"]
            and audit["sequence"] == sequence and audit["spent"] == len(GUARDED) + 3, "incomplete audit")
    raw = (base / "case-pages" / via["head"]).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == audit["head"], "changed snapshot")
    objects = json.loads(raw)[2][3]
    require([o["key"] for o in objects] == [*initial, VACANT], "changed registered inventory")
    for obj in objects:
        key = obj["key"]
        require(obj["version"] == int(key == ORDINARY) and
                (key == VACANT or obj["text"] == final[key]), "unexpected object change")
    require(sources() == originals, "original checkout changed")
    result = dict(build=audit["build"], install=audit["install"], head=audit["head"], protected=list(GUARDED),
                  sourceUnchanged=True, denied=client["denied"], accepted=sequence, spent=audit["spent"],
                  refusedVacancies=3,
                  tests=len(tests), ordinaryVersion=1)
    (base / "summary.json").write_text(encode(result) + "\n")
    print(encode(result))


if __name__ == "__main__":
    main()
