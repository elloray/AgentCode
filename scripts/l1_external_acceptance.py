#!/usr/bin/env python3
"""Exercise the local-only authority. Never grant a deployment capability from a test result."""
import argparse
import os
from pathlib import Path
import sys
import unittest

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python3 -I -S -B")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from l1_external.bundle import CONTRACT, GRADE, LIMITS, Release, inputs
from l1_external_proof import bind
from l1_external_tests.apps import Apps
from l1_external_tests.custody import Custody
from l1_external_tests.durability import Budget, Durability
from l1_external_tests.installation import Installation, Volumes
from l1_external_tests.policy import Policy
from l1_external_tests.publication import Publication
from l1_external_tests.support import ROOT, Case
from l1_managed.common import compact, digest, encode, ensure, measure, parse, sha
from l1_managed.storage import absolute, bounded, disjoint, fingerprint, fresh, newdir, private
import verify_l1

APPS = {"vim": "test_vim", "codex": "test_codex", "app-server": "test_app_server",
        "sublime": "test_sublime"}
CORE = (Policy, Custody, Durability, Publication, Installation, Budget)
BLOCKED = ["independent device and administration", "complete physical capability inventory",
           "authoritative monotonic storage", "independent verifier provenance",
           "verified IO and full executable refinement", "independent operator display and receiver",
           "physical power-loss, partition, recovery and revocation tests"]


def tooling():
    sources = [Path(__file__), HERE / "l1_external_proof.py", HERE / "l1_authority_client.py",
               HERE / "l1_external_observation.lean.in", HERE / "l1_run_proof.py",
               *(HERE / "l1_external_tests").glob("*.py"), ROOT / "examples/l1-external/fix.vim",
               ROOT / "examples/l1-managed/sublime_exercise.py"]
    return {str(p.relative_to(ROOT)): measure(p) for p in sources}


def obligations(release, proofs):
    m = release.m
    ensure(m["sources"] == digest(inputs()), "source or driver does not match release")
    rows = verify_l1.declarations()
    names = [entry["theorem"] for entry in rows]
    runtime = [n for n in names if n.startswith("AgentGuard.L1.Runtime.")]
    prefix = "AgentGuard.L1.Runtime.External."
    external = {n.removeprefix(prefix) for n in runtime if n.startswith(prefix)}
    ensure(len(external) == m["roots"] and parse(bounded(proofs / "sources.json")) == verify_l1.sources()
           and parse(bounded(proofs / "theorems.json")) == rows
           and bounded(proofs / "roots.txt").decode().splitlines() == names, "different proof inventory")
    for label, roots, info in (("proofs", names, "inventory"), ("runtime", runtime, "runtime")):
        data = parse(bounded(proofs / f"{info}.json"))
        ensure(data["roots"] == len(roots) and set(data["axioms"]) <= verify_l1.STANDARD
               and measure(proofs / f"{label}.ndjson") == data["sha256"] == m["proofs"][label],
               "unrecognized proof export")
        if label == "runtime":
            verify_l1.check_runtime(data)
    contract = parse(bounded(release.checked(CONTRACT)))
    ensure(all(set(x["roots"]) <= external and x["premises"] for x in contract["stages"].values()),
           "contract disagrees with theorem inventory")
    return dict(roots=len(names), runtime=len(runtime), external=len(external),
                stages=contract["stages"], edges=len(contract["edges"]),
                exports=m["proofs"], artifacts=m["files"])


def suite(apps, split):
    ensure(len(set(apps)) == len(apps) and set(apps) <= APPS.keys() and type(split) is bool,
           "unknown or repeated test group")
    loader = unittest.defaultTestLoader
    tests = [t for cls in CORE for t in loader.loadTestsFromTestCase(cls)]
    if split:
        tests.append(Volumes("test_split_volume"))
    tests.extend(Apps(APPS[client]) for client in apps)
    names = [t._testMethodName for t in tests]
    ensure(len(names) == len(set(names)) and not loader.errors, "ambiguous test inventory")
    return tests, names


def evidence(folder, tests, preflight, release, apps, split, installation):
    pins, runs, observations = {}, {}, {}
    for key in tests:
        path = folder / key / "result.json"
        raw = bounded(path)
        case = parse(raw)
        ensure(encode(case) == raw, "noncanonical evidence")
        pins[key] = sha(raw)
        v = observations[key] = case["observed"]
        if key in ("test_evidence", "test_vim", "test_codex"):
            session = bounded(path.parent / "run.json", 2 * 1024 * 1024)
            run = parse(session)
            expected = "pipe" if key == "test_evidence" else key.removeprefix("test_")
            ensure(run["client"]["client"]["client"] == expected
                   and run["build"] == release.pin and sha(session) == v["run"]
                   and (expected == "pipe" or run["installation"] == installation)
                   and bind(run)["commit"].decode() == run["final"]["current"], "unbound session")
            runs[expected] = sha(session)
    budget = observations["test_budget"]
    ensure(budget["charged"] == budget["selected"] == 100 and len(budget["durationsNs"]) == 100,
           "incomplete budget observation")
    return dict(schema="agentcode/acceptance/1", grade=GRADE, usesTrustedHost=True, guarantees=LIMITS,
                unavailable=BLOCKED, build=release.pin, proof=preflight, tooling=tooling(), apps=apps,
                installation=installation, distinctFileSystems=split, cases=pins, runs=runs,
                summary={key: observations[key] for key in (
                    "test_surrender", "test_missing_lane", "test_machine", "test_votes", "test_binding",
                    "test_power_boundaries", "test_receiver_exits", "test_claim_interruptions", "test_single_fault",
                    "test_witness_and_floor", "test_race", "test_receiver_race", "test_budget")})


def execute(a, release, proofs, preflight):
    out = absolute(a.out)
    paths = [ROOT, release.path, proofs, out]
    if a.other:
        other = Volumes.other = absolute(a.other)
        ensure(not os.path.lexists(other) and out.parent.stat().st_dev != other.parent.stat().st_dev,
               "two mounted filesystems and a new path required")
        paths.append(other)
    if a.clients:
        Apps.pin = fingerprint(a.expect_install)
        Apps.installation = absolute(a.installation)
        paths.append(Apps.installation)
        ensure(measure(Apps.installation / "installation.json") == Apps.pin, "different installation")
    else:
        ensure(not a.installation and not a.expect_install, "specify enrolled clients")
    disjoint(*paths)
    before = tooling()
    tests, names = suite(a.clients, bool(a.other))
    newdir(out)
    Case.output, Case.release, Case.controls = out, release, {}
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(tests))
    ensure(result.testsRun == len(names) and not result.skipped and result.wasSuccessful(), "failed acceptance")
    release.check()
    ensure(tooling() == before and preflight == obligations(release, proofs), "input change during test")
    data = evidence(out, names, preflight, release, a.clients, bool(a.other), a.expect_install)
    ensure(Case.controls == data["cases"], "case output changed")
    fresh(out / "report.json", encode(data))
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="operation", required=True)
    for name in ("run", "check"):
        p = sub.add_parser(name, allow_abbrev=False)
        p.add_argument("--grade", required=True, choices=[GRADE])
        p.add_argument("--release", required=True, type=Path)
        p.add_argument("--expect-build", required=True)
        p.add_argument("--proof-dir", required=True, type=Path)
        if name == "run":
            p.add_argument("--out", type=Path, required=True)
            p.add_argument("--other", type=Path, help="new directory on another local filesystem")
            p.add_argument("--clients", nargs="+", choices=list(APPS), default=[])
            p.add_argument("--installation", type=Path)
            p.add_argument("--expect-install")
        else:
            p.add_argument("--results", type=Path, required=True)
            p.add_argument("--expect-report", required=True)
    a = parser.parse_args()
    release = Release(a.release, a.expect_build, a.grade)
    proofs = absolute(a.proof_dir)
    preflight = obligations(release, proofs)
    if a.operation == "run":
        d = execute(a, release, proofs, preflight)
    else:
        folder = absolute(a.results)
        private(folder)
        raw = bounded(folder / "report.json")
        ensure(sha(raw) == fingerprint(a.expect_report), "unrecognized acceptance report")
        d = parse(raw)
        apps, split = d["apps"], d["distinctFileSystems"]
        _, names = suite(apps, split)
        ensure(encode(evidence(folder, names, preflight, release, apps, split, d["installation"])) == raw,
               "report mismatch")
    print(compact(dict(grade=GRADE, report=digest(d), tests=len(d["cases"]), apps=d["apps"],
                       runs=d["runs"], build=release.pin, guarantees=LIMITS)))


if __name__ == "__main__":
    os.umask(0o077)
    main()
