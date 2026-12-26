#!/usr/bin/env python3
"""Bind each deployment claim to its checked roots and the actual acceptance receipts.

This is an offline index over a pinned observation. It is not a hardware
attestation. Recheck the exported proofs separately before relying on them.
"""
import argparse
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import l1_workspace
import verify_l1
from l1_deploy import ROOT, inputs, require
from l1_managed.common import digest, encode, measure, sha
from l1_managed.storage import absolute, bounded, fingerprint, fresh, pinned
from l1_owner_acceptance import CONTRACT, LAYOUT, read
from l1_owner_proof import TESTS, replay

TRIALS = {
    "L1.17": ("live-handoff", "repository-handoff", "live-model", "live-model-move", "blocked-actions", "altered-messages"),
    "L1.18": ("deployment-checks", "live-handoff", "live-editors", "blocked-actions"),
    "L1.19": ("split-volume", "storage-faults", "lost-summary", "budget"),
    "L1.20": ("altered-messages", "live-handoff", "lost-summary"),
    "L1.21": ("split-volume", "repository-handoff", "live-model", "live-editors", "receiver", "altered-messages"),
    "L1.22": ("deployment-checks", "split-volume", "live-handoff"),
}
NATIVE = {
    "tools::tests::lost_task_observation_is_not_a_passing_exit": "L1.21",
    "platform::tests::service_can_append_but_cannot_reopen_or_unlink": "L1.19",
    "tools::tests::only_four_bytes_can_start_a_tool": "L1.18",
    "platform::tests::only_a_read_only_random_device_is_classified_as_entropy": "L1.18",
    "register::tests::abrupt_exit_at_each_persistence_and_reply_boundary": "L1.19",
    "register::tests::child_terminates_at_selected_boundary": "L1.19",
    "register::tests::exclusive_even_without_a_cooperative_writer": "L1.19",
    "register::tests::readback_requires_private_unaliased_objects": "L1.19",
    "register::tests::rejects_reused_or_substituted_selection": "L1.19",
}


def native_receipt(log):
    text = bounded(log).decode()
    names = re.findall(r"^test deployment::owner::([A-Za-z0-9_:]+) \.\.\. ok$", text, re.M)
    require(sorted(names) == sorted(NATIVE) and
            re.search(rf"^test result: ok\. {len(NATIVE)} passed; 0 failed; 0 ignored;", text, re.M),
            "missing native storage or descriptor tests")
    return {"log": measure(log), "passed": sorted(names)}


def checked_cases(stats, tests):
    require(set(tests) == TESTS == set().union(*TRIALS.values()) and
            all(digest(v) == stats["tests"][k] for k, v in tests.items()), "changed test result")
    from l1_managed_acceptance import repository_project
    heads = stats["heads"]
    for label, config in (("module", False), ("config", True)):
        target, helper, original, expected, _ = repository_project(config)
        r = tests["repository-handoff"][label]
        require(r["head"] == heads["repo-" + label] and r["source"] == target and r["companion"] == helper
                and r["before"] == sha(original[target]) and r["after"] == sha(expected.encode())
                and r["unchanged"] == sha(original[helper]) and len(r["reports"]) == 5, "repository fixture changed")
        for value in [r["selections"], *r["reports"]]:
            fingerprint(value)
    names = {"live-handoff": "handoff", "blocked-actions": "forbidden", "live-model": "model-fix",
             "live-model-move": "model-move", "budget": "budget-limit", "split-volume": "two-volume",
             "lost-summary": "lost-summary"}
    require(all(tests[k]["head"] == heads[v] for k, v in names.items()) and
            all(tests["live-editors"][role]["head"] == heads["native-" + role] for role in ("vim", "sublime")),
            "unbound session head")
    require(tests["deployment-checks"]["measurements"] == 15 and
            tests["deployment-checks"]["powers"] == 7 and
            tests["blocked-actions"]["denied"] >= 12 and tests["live-handoff"]["blocked"] == 1 and
            tests["live-model"]["count"] == 4 and tests["live-model-move"]["count"] == 5,
            "incomplete client tests")
    move, faults, loss = (tests[k] for k in ("split-volume", "storage-faults", "lost-summary"))
    require(move["volume"] is True and (move["sequence"], move["revision"], move["spent"]) == (7, 8, 6)
            and faults == {"slots": 8, "unchanged": True, "rollback": "frozen"}
            and loss["sequence"] == 2 and loss["editVersion"] == 1 and loss["repeated"] is False
            and tests["budget"]["spent"] == 100 and tests["budget"]["denied"] == 2, "storage or recovery")
    r, altered = tests["receiver"], tests["altered-messages"]
    require(r["ref"] == "refs/heads/main" and r["local"] is True and r["singleUse"] is True and
            r["substitutionControls"] >= 18 and r["receiptControls"] >= 4, "receiver tests")
    require(altered["count"] == len(set(altered["cases"])) and
            {"blind-always-allow", "same-length-suite", "binding-3", "inject-push", "diagnostic-body"}
            <= set(altered["cases"]), "missing negative cases")
    negative = set(stats["negative"])
    require({f"wrong-measurement-{i}" for i in range(15)} <= negative and
            {label + power for label in ("delegate-", "missing-") for power in read(LAYOUT)} <= negative and
            {"missing-witness", "missing-page", "missing-slot", "missing-genesis"} <= negative and
            {"expired-turn", "late-turn", "model-no-reply", "relay-deadline", "relay-invalid"} <= negative and
            {"inherited-fd", "unconfined-parent", "invalid-tool"} <= {r[0] for r in stats["refusals"]}, "missing deployment cases")


def validation(data, evidence, tests, native):
    stats = data["acceptance"]
    checked_cases(stats, tests)
    require(native["passed"] == sorted(NATIVE), "incomplete native tests")
    fingerprint(native["log"])
    rows = {r["theorem"]: r for r in verify_l1.declarations()}
    cert = data["reports"][-1]["attestation"]
    contract = read(CONTRACT)
    require(set(TRIALS) == set(contract["claims"]) and contract == cert["contract"], "coverage drift")
    claims = {}
    for key, names in TRIALS.items():
        claim = contract["claims"][key]
        roots = [rows["AgentGuard.L1.Runtime.Owner." + name] for name in claim["roots"]]
        claims[key] = dict(claim, roots=roots, native=sorted(n for n, k in NATIVE.items() if k == key),
                           results={name: stats["tests"][name] for name in names})
    scripts = [*ROOT.glob("scripts/l1_owner*.*"), ROOT / "scripts/l1_run_proof.py",
               ROOT / "scripts/l1_managed_acceptance.py",
               ROOT / "scripts/acceptance.sh", ROOT / "scripts/verify_l1.py"]
    return dict(schema="agentcode/owner-validation/1", evidence=evidence, acceptance=digest(stats),
                installation=stats["install"], build=stats["build"], deployment=digest(cert),
                assumptions=dict(hostTrusted=True, independentIdentity=False, localOnly=True),
                proofExports={k: cert[k] for k in ("proofs", "runtime", "program", "launcher", "service")},
                source=digest(inputs(ROOT)), adapter=digest({k: sha(v) for k, v in l1_workspace.sources().items()}),
                validationTools={p.name: measure(p) for p in scripts}, claims=claims, native=native, tests=tests)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--collect", type=Path, help="complete owner run with observed/, register.log and tests/")
    source.add_argument("--check", type=Path, help="portable observed/ with validation.json")
    parser.add_argument("--expect-evidence")
    parser.add_argument("--expect-validation")
    args = parser.parse_args()
    if args.collect:
        if not args.expect_evidence or args.expect_validation:
            parser.error("--collect requires only --expect-evidence")
        base = absolute(args.collect)
        folder, pin = base / "observed", fingerprint(args.expect_evidence)
        data = replay(folder, pin)
        native = native_receipt(base / "register.log")
        tests = {k: pinned(base / "tests" / (k + ".json"), data["acceptance"]["tests"][k]) for k in TESTS}
        report = validation(data, pin, tests, native)
        fresh(folder / "validation.json", encode(report))
    else:
        if not args.expect_validation or args.expect_evidence:
            parser.error("--check requires only --expect-validation")
        folder = absolute(args.check)
        saved = pinned(folder / "validation.json", args.expect_validation)
        pin = fingerprint(saved["evidence"])
        report = validation(replay(folder, pin), pin, saved["tests"], saved["native"])
        require(digest(report) == args.expect_validation, "deployment evidence does not match local sources")
    print("Owner validation " + digest(report), flush=True)


if __name__ == "__main__":
    main()
