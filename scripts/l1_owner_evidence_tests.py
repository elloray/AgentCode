#!/usr/bin/env python3
"""Independent, read-only negative controls over an owner observation."""
import argparse
from copy import deepcopy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from l1_deploy import require
from l1_managed.common import digest, measure
from l1_managed.storage import absolute, fingerprint
from l1_owner_proof import projections, replay, ZERO


def verify(src, expected):
    folder = absolute(src)
    data = replay(folder, fingerprint(expected))
    count = 0

    def reject(where, value, reason, *, rebind=False):
        nonlocal count
        changed = deepcopy(data)
        target = changed
        for key in where[:-1]:
            target = target[key]
        require(target[where[-1]] != value, "unchanged negative control")
        target[where[-1]] = value
        if rebind:
            # Exercise the inner constraints separately from the external pin.
            changed["handoff"]["reports"] = [digest(r) for r in changed["reports"]]
            changed["acceptance"]["tests"]["live-handoff"] = digest(changed["handoff"])
        try:
            projections(changed)
        except ValueError as err:
            require(reason in str(err), "wrong rejection for " + str(where) + ": " + str(err))
            count += 1
        else:
            raise AssertionError("altered observation accepted " + str(where))

    reject(["acceptance", "complete"], False, "full owner acceptance")
    reject(["acceptance", "contract"], ZERO, "full owner acceptance")
    reject(["platform"], [], "changed test platform")
    reject(["suite"], "[]", "unbound page")
    reject(["handoff", "first"], ZERO, "unbound session")
    reject(["handoff", "denied"], "{}", "changed refusal", rebind=True)
    reject(["handoff", "refusal"], "{}", "changed refusal", rebind=True)
    reject(["handoff", "selections"], ZERO, "final selector", rebind=True)
    reject(["reports", 1, "client", "transport"], "mock", "unconfirmed handoff", rebind=True)
    reject(["reports", 2, "client", "connection"], data["reports"][1]["client"]["connection"],
           "unconfirmed handoff", rebind=True)
    reject(["reports", 1, "client", "ownerConfined"], False, "invalid service isolation", rebind=True)
    reject(["reports", 1, "client", "toolTrace"], [9, 0], "invalid service isolation", rebind=True)
    reject(["reports", 2, "client", "toolTrace"], [2], "invalid service isolation", rebind=True)
    reject(["reports", 2, "client", "toolTrace"], [1, 0, 2, 0], "unexpected tool roles", rebind=True)
    reject(["reports", 2, "client", "handles"], [], "missing handoff snapshot", rebind=True)
    reject(["reports", 2, "client", "events", 2, "request"], ZERO, "substituted input", rebind=True)
    reject(["reports", 2, "client", "events", 2, "reply"], ZERO, "substituted input", rebind=True)
    reject(["reports", 3, "advanced"], False, "unconfirmed recovery", rebind=True)
    reject(["reports", 4, "attestation", "hostTrusted"], False, "deployment mismatch", rebind=True)
    reject(["reports", 4, "attestation", "independentIdentity"], True, "deployment mismatch", rebind=True)
    reject(["reports", 4, "witness", "slot"], ZERO, "final selector", rebind=True)
    for i in range(6):
        reject(["records", i], "{}", "broken witness lineage")
        reject(["pages", i], data["pages"][i] + " ", "bad report" if i in (0, 1, 5) else "broken witness lineage")
    for i in range(5):
        reject(["replies", i], data["replies"][i] + " ", "substituted input")
    require(measure(folder / "evidence.json") == expected, "mutated input manifest")
    print(f"Refused all {count} altered owner observations", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--expect-evidence", required=True)
    args = parser.parse_args()
    verify(args.replay, args.expect_evidence)
