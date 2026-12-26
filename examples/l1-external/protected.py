#!/usr/bin/env python3
"""Exercise the existing immutable-file schedule through a fresh, confined authority and Vim."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python3 -I -S -B")
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "examples/l1-owner")]

from verify_protected import GUARDED, ORDINARY, VACANT, script, sources
from l1_external.bundle import GRADE, LIMITS
from l1_managed.common import BASE_ENV, compact, digest, encode, ensure, parse
from l1_managed.storage import absolute, disjoint, fingerprint, fresh, newdir


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--grade", required=True, choices=[GRADE])
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--expect-build", required=True)
    parser.add_argument("--installation", type=Path, required=True)
    parser.add_argument("--expect-install", required=True)
    parser.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    base, install, release = map(absolute, (a.out, a.installation, a.release))
    disjoint(base, install, release, ROOT)
    initial = sources()
    newdir(base)
    before = {k: v.decode() for k, v in initial.items()}
    after = {**before, ORDINARY: "# L1 isolated fixture\n" + before[ORDINARY]}
    tests = [dict(kind="text", key=k, expected=v) for k, v in after.items()]
    tests.append(dict(kind="text", key=VACANT, expected=None))
    spec = dict(files=list(initial), vacant=[VACANT], tests=tests)
    actions, schedule = script(after[ORDINARY])
    fresh(base / "actions.vim", actions.encode())
    common = ["--grade", GRADE, "--release", release, "--expect-build", fingerprint(a.expect_build)]

    def call(label, op, *args, status=0):
        program = "l1_authority_client.py" if op == "vim" else "l1_authority.py"
        command = [sys.executable, "-I", "-S", "-B", ROOT / "scripts" / program, op, *common, *args]
        result = subprocess.run(command, cwd="/", input=b"", env=BASE_ENV, capture_output=True, timeout=300)
        fresh(base / (label + ".stdout"), result.stdout)
        fresh(base / (label + ".stderr"), result.stderr)
        ensure(result.returncode == status and (not result.stdout if status else not result.stderr),
               "unexpected command outcome " + label)
        return parse(result.stderr if status else result.stdout)

    for i, key in enumerate(("migrations/new.sql", "MiGrAtIoNs/new.sql", ".github/workflows/new.yml")):
        name = f"denied-{i}"
        bad = dict(spec, vacant=[VACANT, key])
        path = base / (name + ".json")
        fresh(path, encode(bad))
        call(name, "enroll", "--home", base / name, "--project", ROOT, "--spec", path,
             "--expect-spec", digest(bad), status=2)
        ensure(not (base / name).exists(), "unexpected authority created")
    path = base / "spec.json"
    fresh(path, encode(spec))
    home = base / "authority"
    start = call("enroll", "enroll", "--home", home, "--project", ROOT, "--spec", path,
                 "--expect-spec", digest(spec))
    account = ["--home", home, "--expect-origin", start["origin"], "--floor", start["floor"]]
    result = call("client", "vim", *account, "--installation", install, "--expect-install",
                  fingerprint(a.expect_install), "--expect-epoch", "0", "--script", base / "actions.vim")
    nonce = secrets.token_hex(32)
    check = call("inspect", "inspect", *account, "--challenge", nonce)
    ensure(check["challenge"] == nonce and check["origin"] == start["origin"]
           and check["publication"] == "unissued" and check["tested"] and check["stopped"]
           and check["position"] == check["revision"] == schedule.count(True)
           and check["spent"] == len(GUARDED) + 3 and result["authoritative"] is False
           and [x["ok"] for x in result["client"]["events"]] == schedule, "different effect history")
    # Independent operator review checks the final candidate tree. No approval or ref update.
    review = call("review", "review", *account, "--expect-epoch", "0", "--ttl", "120")
    ensure(review["changes"] == [dict(key=ORDINARY, before=before[ORDINARY], after=after[ORDINARY], version=1)]
           and review["old"] == check["current"] and sources() == initial, "unexpected file changes")
    summary = dict(build=a.expect_build, installation=a.expect_install, grade=GRADE, guarantees=LIMITS,
                   protected=list(GUARDED), sourceUnchanged=True, denied=schedule.count(False),
                   accepted=schedule.count(True), spent=check["spent"], refusedVacancies=3,
                   tests=len(tests), ordinaryVersion=1, publication="unissued")
    fresh(base / "summary.json", encode(summary))
    print(compact(summary))


if __name__ == "__main__":
    os.umask(0o077)
    main()
