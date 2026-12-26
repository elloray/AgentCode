#!/usr/bin/env python3
"""Collect one new synthetic session or re-prove a pinned observation as data only."""
import argparse
from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python3 -I -S -B")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from l1_external.bundle import FILES, GRADE, LIMITS, SCHEMA, Release, inputs
from l1_external.journal import LANES, State
from l1_external.proposal import ZERO
from l1_external.receiver import OPERATOR, REF, commit_data, oid
from l1_external_tests.observation import ACTIONS, AFTER, BEFORE, KEY, KINDS, automatic_demo
from l1_external_tests.support import ROOT, packet
from l1_managed.common import compact, digest, encode, ensure, measure, natural, parse, sha, shape
from l1_managed.storage import (POLICY, POLICY_NAME, absolute, bounded, disjoint, fingerprint,
                                fresh, newdir)
from l1_run_proof import check_proof

TEMPLATE = HERE / "l1_external_observation.lean.in"
ROOTS = ["AgentGuard.L1.Runtime.External.Observed." + key for key in
         ("effective", "once", "initial", "reading", "editing", "testing", "stopping", "received", "connected")]


def objects(changed):
    policy = bounded(ROOT / POLICY_NAME)
    ensure(sha(policy) == POLICY, "wrong protocol")
    return [dict(key=POLICY_NAME, text=policy.decode(), version=0),
            dict(key=KEY, text=AFTER if changed else BEFORE, version=int(changed))]


def tree(changed):
    """Independently form both levels of the exact two-file SHA-256 Git tree."""
    a, b = [bytes.fromhex(oid("blob", f["text"].encode())) for f in objects(changed)]
    sub = bytes.fromhex(oid("tree", b"100644 add.py\0" + b))
    return oid("tree", b"100644 AGENT-PROTOCOL.md\0" + a + b"40000 src\0" + sub)


CONTROLS = ("release", "registration", "voteA", "voteB", "registry", "receiver")


def check_client(d):
    response = d["client"]
    shape(response, "grade", "authoritative", "client", "transcript")
    ensure(response["grade"] == GRADE and response["authoritative"] is False, "wrong interface")
    c = response["client"]
    kind = c["client"]
    ensure(kind in ("codex", "vim", "pipe") and len(c["events"]) == len(response["transcript"]) == 4,
           "wrong trace")
    if kind == "pipe":
        ensure(d["installation"] is None, "unexpected profile")
    else:
        fingerprint(d["installation"])
    if kind == "codex":
        probes = [dict(resource=k, operation=op, allowed=k == "scratch")
                  for k in ("scratch", *CONTROLS) for op in ("fs/writeFile", "fs/readFile")]
        probes.append(dict(resource="process", operation="command/exec", allowed=False))
        ensure(encode(c["controls"]) == encode(probes) and c["outcome"]["reason"] == "stopped",
               "missing Codex control")
    if kind == "vim":
        ensure(c["controls"] == list(CONTROLS) and c["peer"] == "credentials+live-pid",
               "missing Vim control")
    return c["events"]


def check_view(state, d, final):
    supplied = d["final" if final else "seen"]
    expected = dict(challenge=fingerprint(supplied["challenge"]), origin=d["origin"], floor=state.tip,
                    rows=14 if final else 10, epoch=0, enabled=True, head=state.head, position=4, revision=4,
                    spent=2, tested=True, stopped=True, pending=False, claimed=final,
                    current=d["issued"]["commit"] if final else d["repository"]["base"],
                    publication="applied" if final else "unissued", grade=GRADE, guarantees=LIMITS)
    ensure(encode(supplied) == encode(expected), "mismatched operator view")


def check_release(d):
    m = d["release"]
    shape(m, "schema", "grade", "guarantees", "sources", "files", "git", "tools", "proofs", "roots")
    ensure(d["schema"] == "agentcode/observation/1" and m["schema"] == SCHEMA
           and m["grade"] == d["grade"] == GRADE and digest(m) == fingerprint(d["build"])
           and encode(m["guarantees"]) == encode(d["guarantees"]) == encode(LIMITS)
           and set(m["files"]) == FILES and m["sources"] == digest(inputs()), "different authority")
    repo = d["repository"]
    shape(repo, "repository", "operator", "tree", "base", "created")
    ensure(repo["operator"] == digest([OPERATOR, fingerprint(repo["repository"])])
           and repo["tree"] == tree(False) and natural(repo["created"])
           and repo["base"] == oid("commit", commit_data(repo["tree"], None, ZERO, ZERO, repo["created"])),
           "unrecognized base")


def check_review(d, state, candidate):
    repo = d["repository"]
    base, head, token, when = repo["base"], state.head, fingerprint(candidate[11]), candidate[12]
    commit = oid("commit", commit_data(tree(True), base, head, token, when))
    run = fingerprint(state.history[4][0])
    target = [repo["repository"], REF, base, commit, tree(True), [base], POLICY, d["build"], head,
              run, repo["operator"], token, when, when + 600, objects(True)]
    review = dict(review=sha(state.review.encode()), destination=repo["repository"], ref=REF, old=base,
                  commit=commit, tree=tree(True), run=run, cases=[["text", KEY, AFTER]], expires=when + 600,
                  changes=[dict(key=KEY, before=BEFORE, after=AFTER, version=1)],
                  grade=GRADE, guarantees=LIMITS, floor=state.tip)
    ensure(encode(target) == encode(candidate) and encode(d["review"]) == encode(review),
           "different publication contents or operator diff")


def bind(d):
    """Only emit fields of the fixed grammar. No filenames or Lean syntax from a run."""
    shape(d, "schema", "grade", "guarantees", "client", "installation", "release", "build", "origin",
          "repository", "seen", "review", "approval", "issued", "final", "records")
    check_release(d)
    events = check_client(d)
    records = d["records"]
    ensure(len(records) == len(KINDS), "unexpected number of records")
    genesis = parse(records[1][2].split("\nR ", 1)[1])[6]
    state = State(genesis, fingerprint(d["origin"]))
    domain = fingerprint(state.domain)
    setup = dict(files=objects(False), epoch=domain, artifact=POLICY_NAME, hosts=[], branches=[],
                 checks=[dict(key=POLICY_NAME, expected=objects(False)[0]["text"])])
    scope = [setup, d["build"], compact([["text", KEY, AFTER]]), digest(d["release"]["tools"]),
             d["release"]["sources"], 1]
    ensure(genesis == compact([ZERO, ZERO, [scope, [], [], objects(False), None, 0, False], None]),
           "wrong genesis")
    data = dict(page0=genesis, domain=domain)
    for i, (triple, kind) in enumerate(zip(records, KINDS, strict=True)):
        head = encode([i, state.tip, kind]) + b"\n"
        raw = triple[2].encode()
        body = raw[len(head) + 2:]
        ensure(triple == [(head + prefix + body).decode() for prefix in LANES], "not identical A, B and R")
        state = replace(state.advance(kind, body), ordinal=i + 1, tip=sha(raw))
        if kind == "open":
            data["peer"] = fingerprint(state.peer)
        elif kind == "select":
            idx = (i - 1) // 2
            req, resp, event = parse(body)[11], state.pending, events[idx]
            expected = ACTIONS[idx]
            # Vim hashes its parsed JSON. The independent stream adapter retains byte digests as well.
            wire = d["client"]["transcript"][idx]
            ensure(compact(parse(req)) == packet(idx + 1, idx, expected)
                   and wire == dict(request=sha(req.encode()), reply=sha(resp.encode()))
                   and encode(state.history[3]) == encode(objects(idx > 0))
                   and state.history[0] == scope and event["op"] == expected["op"]
                   and event["ok"] is True and natural(event["revision"]) and event["revision"] == idx + 1
                   and event["packet"] == digest(parse(req)) and event["reply"] == digest(parse(resp)),
                   "unbound interaction")
            data.update({f"frame{idx}": body.decode(), f"request{idx}": req, f"reply{idx}": resp,
                         f"page{idx + 1}": state.page})
        elif kind == "close":
            check_view(state, d, False)
        elif kind == "review":
            data["candidate"] = parse(body)[4]
            check_review(d, state, parse(data["candidate"]))
        elif kind == "approve":
            ensure(encode(d["approval"]) == encode(dict(approval=state.tip, floor=state.tip, grade=GRADE,
                                                        guarantees=LIMITS)), "different approval")
        elif kind == "claim":
            data["claim"] = body.decode()
        elif kind == "applied":
            target, actual, issued = parse(body)
            ensure(encode(d["issued"]) == encode(dict(publication="applied", commit=target, floor=state.tip,
                                                      grade=GRADE, guarantees=LIMITS)), "wrong receipt")
            data.update(commit=target, old=actual, issued=str(issued))
    check_view(state, d, True)
    ensure(state.applied and d["seen"]["challenge"] != d["final"]["challenge"], "unconfirmed update")
    return {key: value.encode() for key, value in data.items()}


def replay(raw, pin, dest):
    ensure(sha(raw) == fingerprint(pin) and len(raw) <= 2 * 1024 * 1024, "run digest or size")
    d = parse(raw)
    ensure(raw == encode(d), "noncanonical observation")
    fields = bind(d)
    folder = dest / "data"
    newdir(folder)
    for name, body in fields.items():
        fresh(folder / name, body)
    fresh(dest / "run.json", raw)
    sources = {p.name: measure(p) for p in (TEMPLATE, Path(__file__), HERE / "l1_run_proof.py",
                                          HERE / "verify_l1.py", HERE / "l1_external_tests/observation.py",
                                          HERE / "l1_external_tests/support.py")}
    print(f"Bound {d['client']['client']['client']} run {pin} to 14 triplets", flush=True)
    with tempfile.TemporaryDirectory(prefix="l1-external-observation-") as tmp:
        result = check_proof(folder, dest, Path(tmp), template=TEMPLATE, roots=ROOTS, external=True)
    ensure(result["template"] == sources[TEMPLATE.name] and bind(d) == fields
           and measure(dest / "run.json") == pin
           and {p.name: bounded(p) for p in folder.iterdir()} == fields, "inputs changed during proof")
    summary = dict(schema="agentcode/observation-proof/1", grade=GRADE, guarantees=LIMITS,
                   build=d["build"], run=pin, client=d["client"]["client"]["client"],
                   inputs={k: sha(v) for k, v in fields.items()}, tooling=sources,
                   commit=fields["commit"].decode(), **result)
    fresh(dest / "proof.json", encode(summary))
    print(compact(dict(grade=GRADE, run=pin, result=digest(summary), roots=len(ROOTS),
                       proof=result["proof"]["sha256"], guarantees=LIMITS)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("collect", "check"):
        p = sub.add_parser(name, allow_abbrev=False)
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--grade", required=True, choices=[GRADE])
        if name == "collect":
            p.add_argument("--release", type=Path, required=True)
            p.add_argument("--expect-build", required=True)
            p.add_argument("--client", choices=("pipe", "vim", "codex"), required=True)
            p.add_argument("--installation", type=Path)
            p.add_argument("--expect-install")
        else:
            p.add_argument("--run", type=Path, required=True)
            p.add_argument("--expect-run", required=True)
    a = parser.parse_args()
    out = absolute(a.out)
    if a.action == "check":
        path = absolute(a.run)
        disjoint(out, ROOT, path)
        raw = bounded(path, 2 * 1024 * 1024)
        ensure(sha(raw) == fingerprint(a.expect_run), "unrecognized observation")
        newdir(out)
        replay(raw, a.expect_run, out)
    else:
        release = Release(a.release, a.expect_build, a.grade)
        disjoint(out, ROOT, release.path)
        if a.client == "pipe":
            ensure(not a.installation and not a.expect_install, "unexpected client installation")
        else:
            disjoint(absolute(a.installation), out, ROOT, release.path)
            fingerprint(a.expect_install)
        newdir(out)
        d = automatic_demo(release, out / "fixture", a.client, a.installation, a.expect_install)
        bind(d)
        fresh(out / "run.json", encode(d))
        print(compact(dict(grade=GRADE, client=a.client, run=digest(d), guarantees=LIMITS)))


if __name__ == "__main__":
    os.umask(0o077)
    main()
