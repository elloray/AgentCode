#!/usr/bin/env python3
"""Check archived L1 client observations, then edit independent in-memory copies.

This is a fast test of capture and replay validation, separate from the
kernel proofs. No client, file mutation, external service or compiler.
"""
import argparse
from copy import deepcopy
from pathlib import Path

import verify_l1
from l1_deploy import require, sha
from l1_managed.common import digest, encode, sha as hash_bytes
from l1_managed.storage import absolute, bounded, fingerprint, pinned
from l1_managed_proof import (ACCESS, ACCESS_ROOTS, ROOTS, SAMPLES, TEMPLATE, projections,
                              validate_basis)


def check(directory, expected):
    folder = absolute(directory)
    meta = pinned(folder / "evidence.json", fingerprint(expected))
    require(meta["template"] == sha(TEMPLATE) and meta["roots"] == ROOTS and
            meta["proof"]["sha256"] == sha(folder / "observation.ndjson"), "unrecognized proof")
    original = pinned(folder / "observations.json", meta["observation"])
    require(meta["acceptance"] == digest(original["acceptance"]) and
            meta["build"] == original["build"] and meta["install"] == original["install"],
            "unbound manifest")
    raw = projections(original)
    require(meta["inputs"] == {k: hash_bytes(v) for k, v in raw.items()} ==
            {p.name: sha(p) for p in (folder / "data").iterdir()}, "input mismatch")

    wrong = "0" * 64
    count = 0

    def reject(label, path, value, reason):
        nonlocal count
        changed = deepcopy(original)
        target = changed
        for key in path[:-1]:
            target = target[key]
        require(target[path[-1]] != value, "control did not change its subject")
        target[path[-1]] = value
        try:
            projections(changed)
        except ValueError as exc:
            require(str(exc) == reason, f"{label} failed for an unexpected reason: {exc}")
        else:
            raise AssertionError(f"accepted invalid {label}")
        print(f"Refused {label}: {reason}")
        count += 1

    reject("different measurement", ["seen", 1], wrong, "host or observed measurements changed")
    reject("incomplete test selection", ["acceptance", "skipped"], 1, "incomplete acceptance")
    reject("different permission report", ["permissions", "files", "roots"], [], "invalid enrollment evidence")
    reject("different session head", ["sessions", "move", "head"], wrong, "observation receipt mismatch")
    reject("missing client record", ["sessions", "handoff", "clients"], [], "observation receipt mismatch")
    reject("modified reply", ["sessions", "vim", "trace", 0, "reply", "ok"], False,
           "observation receipt mismatch")
    reject("different test scope", ["sessions", "codex", "receipt", "scope"], wrong, "rebound test")
    reject("different toolchain", ["sessions", "sublime", "history", 0, 3], wrong, "unexpected proof fixture")
    reject("different version", ["sessions", "batch", "history", 3, 1, "version"], 8, "unexpected final state")
    reject("different final bytes", ["sessions", "repository", "live"], "", "unexpected final state")
    reject("different helper", ["sessions", "repository", "unchanged"], "", "unrelated module changed")
    program = original["sessions"]["program"]
    reject("changed final source character", ["sessions", "program", "visible"],
           program["visible"][:-1] + "!", "unexpected final state")
    reject("truncated companion module", ["sessions", "program", "unchanged"],
           program["unchanged"][:-1], "unrelated module changed")
    reject("shortened raw edit", ["sessions", "program", "history", 1, 0, 2, 2],
           program["history"][1][0][2][2][:-1], "unbound accepted packet")
    reject("different port", ["sessions", "handoff", "history", 1, 0, 2, 0], 0,
           "unbound accepted packet")
    reject("different destination bytes", ["sessions", "batch", "moved"], "", "renamed bytes changed")
    reject("different published object", ["sessions", "codex", "git", "actual"], wrong, "wrong local candidate")
    require(digest(original) == meta["observation"], "test modified its evidence")
    totals = [0, 0, 0]
    for name in SAMPLES:
        row = original["sessions"][name]
        accepted = sum(len(chunk) for chunk in row["history"][1])
        refused = len(row["trace"]) - accepted
        frames = sum(len(chunk) for chunk in row["history"][2])
        totals = [n + m for n, m in zip(totals, (accepted, refused, frames))]
    print(encode(dict(accepted=totals[0], denied=totals[1], frames=totals[2],
                      responses=sum(totals[:2]), sessions=len(SAMPLES), rejected_controls=count)).decode())
    return meta, original


def check_access(folder, expected, base, meta, original):
    """Check that the larger export includes the exact 36 original roots.
    This checks the inventory and linkage, not the proof terms themselves."""
    item = pinned(folder / "access.json", fingerprint(expected))
    validate_basis(base, meta, original, meta["inputs"])
    require(sha(folder / "observations.json") == meta["observation"] and
            {f.name: sha(f) for f in (folder / "data").iterdir()} == meta["inputs"],
            "different access observations")
    roots = ROOTS + ACCESS_ROOTS
    export = folder / "observation.ndjson"
    require(sha(export) == item["proof"]["sha256"], "changed access export")
    info = verify_l1.inventory(export, set(roots))
    verify_l1.check_runtime(info)
    source = hash_bytes(bounded(TEMPLATE) + b"\n" + bounded(ACCESS))
    require(digest(meta) == sha(base / "evidence.json"), "managed manifest changed")
    reference = dict(meta, basis=digest(meta), template=source, roots=roots, proof=info)

    def verify(candidate):
        require(candidate["basis"] == reference["basis"], "wrong parent")
        require(candidate["roots"] == roots, "missing or reordered roots")
        require(candidate["template"] == source, "wrong local template")
        require(encode(candidate) == encode(reference), "different derivation")

    verify(item)
    controls = [
        ("certificate from another run", dict(item, basis="0" * 64), "wrong parent"),
        ("missing new theorem", dict(item, roots=roots[:-1]), "missing or reordered roots"),
        ("missing original theorem", dict(item, roots=roots[1:]), "missing or reordered roots"),
        ("original template alone", dict(item, template=meta["template"]), "wrong local template"),
        ("original export alone", dict(item, proof=meta["proof"]), "different derivation"),
    ]
    for label, changed, reason in controls:
        try:
            verify(changed)
        except ValueError as exc:
            require(str(exc) == reason, f"unexpected rejection for {label}")
        else:
            raise AssertionError(f"accepted invalid {label}")
        print(f"Refused {label}: {reason}")
    print(encode(dict(original_roots=len(ROOTS), access_roots=len(ACCESS_ROOTS),
                      combined=len(roots), rejected_linkage_controls=len(controls))).decode())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--replay", type=Path, required=True)
    cli.add_argument("--expect-evidence", required=True)
    cli.add_argument("--access", type=Path, help="also check a --derive-access output")
    cli.add_argument("--expect-access", help="independent access digest")
    args = cli.parse_args()
    if (args.access is None) != (args.expect_access is None):
        cli.error("--access and --expect-access must be used together")
    basis, data = check(args.replay, args.expect_evidence)
    if args.access:
        check_access(absolute(args.access), args.expect_access, absolute(args.replay), basis, data)
