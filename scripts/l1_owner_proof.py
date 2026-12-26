#!/usr/bin/env python3
"""Replay the complete synthetic Codex-to-Vim custody change.

The collector requires a separately retained acceptance digest. It extracts
just the synthetic handoff, the native receipts and selector records. Device
identifiers in origin stay on the test host. The offline checker reconstructs
every projection before it compiles the reviewed, local Lean source.
"""
import argparse
import os
from pathlib import Path
import sys
import tempfile

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import l1_workspace as bootstrap
import verify_l1
from l1_deploy import ROOT, require
from l1_managed import installation
from l1_managed.common import digest, encode, measure, parse, sha
from l1_managed.storage import POLICY, absolute, bounded, disjoint, fingerprint, fresh, newdir, pinned
from l1_owner_acceptance import CONTRACT, LAYOUT, EXAMPLE, flatten, invoke_with_input, read, selection, tool_roles
from l1_run_proof import check_proof

TEMPLATE = SCRIPTS / "l1_owner_observation.lean.in"
ROOTS = ["AgentGuard.L1.Runtime.Owner.Observed." + name for name in (
    "deployment", "handles", "tool_protocol", "origin", "codex_read", "blocked", "vim_read", "save", "trial", "stop",
    "full_chain", "same_editor", "no_second_save", "wrong_source", "wrong_test", "wrong_reply",
    "wrong_version", "wrong_deployment", "contiguous", "persisted_save", "attested_run", "observed_change",
)]
REPORTS = ("00-init", "01-codex", "02-vim", "03-recover", "04-attest")
TESTS = {"deployment-checks", "blocked-actions", "split-volume", "storage-faults", "lost-summary", "receiver",
         "live-editors", "live-handoff", "repository-handoff", "altered-messages", "live-model", "live-model-move", "budget"}
ZERO = "0" * 64


def receipt(stats):
    require(stats["schema"] == "agentcode/owner-acceptance/1" and stats["complete"] is True and
            set(stats["tests"]) == TESTS and stats["contract"] == measure(CONTRACT),
            "full owner acceptance required")
    for value in [stats["build"], stats["install"], *stats["tests"].values(), *stats["heads"].values()]:
        fingerprint(value)


def capture(base, results, settings):
    stats = pinned(base / "results.json", results)
    receipt(stats)
    require(stats["build"] == settings.build and stats["install"] == settings.install, "installation mismatch")
    for name in sorted(TESTS):
        pinned(base / (name + ".json"), stats["tests"][name])
    proof = pinned(base / "live-handoff.json", stats["tests"]["live-handoff"])
    fixture = base / "handoff"
    reports = [pinned(fixture / (name + ".json"), pin)
               for name, pin in zip(REPORTS, proof["reports"], strict=True)]
    volume = fixture / "pages"
    witness = fixture / "witness-handoff"
    require(sorted(p.name for p in witness.iterdir()) == [f"slot-{i:04d}" for i in range(6)],
            "wrong selector inventory")
    records = [bounded(witness / f"slot-{i:04d}") for i in range(6)]
    pages = [bounded(volume / fingerprint(parse(slot)["page"])) for slot in records]
    deployment = reports[-1]["attestation"]
    observed = list(settings.observed_pins)
    observed[11] = measure(LAYOUT)
    origin = pinned(volume / "origin", reports[-1]["witness"]["origin"])
    require(deployment["pins"] == observed and origin["deploy"] == digest(deployment) and
            deployment["proofs"] == measure(settings.release / "proofs/proofs.ndjson") and
            deployment["runtime"] == measure(settings.release / "proofs/runtime.ndjson"),
            "changed runtime or installation")
    replies = []
    for i, content in enumerate(pages[1:], 1):
        msg = selection(parse(pages[i-1]), sha(content), content, origin["suite"])
        grant = invoke_with_input(settings.release / "agent-guard-kernel", "--l1-owner", encode(msg))
        require(grant[:5] == ["select", sha(pages[i-1]), i, sha(content), content.decode()], "changed grant")
        replies.append(grant[5])
    settings.recheck()
    return dict(acceptance=stats, handoff=proof, reports=reports, suite=origin["suite"],
                platform=settings.expected["platform"],
                records=[s.decode() for s in records], pages=[p.decode() for p in pages], replies=replies)


def projections(data):
    """Check the chain from both ends. All generated names are fixed here."""
    stats, h, reports = data["acceptance"], data["handoff"], data["reports"]
    receipt(stats)
    require(digest(h) == stats["tests"]["live-handoff"] and h["head"] == stats["heads"]["handoff"]
            and h["revision"] == 5 and h["blocked"] == 1 and
            [digest(r) for r in reports] == h["reports"], "unbound session")
    init, first, last, recovery, audit = reports
    cert = audit["attestation"]
    pins = cert["pins"]
    require(digest(data["platform"]) == pins[13], "changed test platform")
    deps = digest([data["platform"], "isolated-stdlib-only", "clangd-fallback-no-includes", pins[12]])
    require(cert["schema"] == "agentcode/l1-owner-evidence/1" and cert["domain"] == "local"
            and cert["build"] == stats["build"] == pins[1] and cert["install"] == stats["install"]
            and cert["policy"] == POLICY == pins[0] and cert["graph"] == read(LAYOUT)
            and pins[11] == measure(LAYOUT) and cert["contract"] == read(CONTRACT)
            and cert["contractSha256"] == stats["contract"] and cert["hostTrusted"] is True
            and cert["independentIdentity"] is False and cert["localOnly"] is True
            and cert["service"] == measure(SCRIPTS / "l1_managed/owner-service.sb")
            and cert["launcher"] == measure(ROOT / "proxy/src/deployment/owner/tool_ops.rs")
            and cert["program"] == measure(ROOT / "proxy/src/deployment/owner/program.rs"), "deployment mismatch")
    for r, op, index in zip(reports, ("init", "serve", "serve", "recover", "attest"), (0, 1, 5, 5, 5), strict=True):
        require(r["operation"] == "owner-" + op and r["deployment"] == digest(cert) and
                r["build"] == stats["build"] and r["install"] == stats["install"] and
                r["sequence"] == r["revision"] == index and r["spent"] == min(index, 3) and
                r["stopped"] == r["tested"] == (index == 5) and
                r["head"] == sha(data["pages"][index].encode()), "bad report")
    require(recovery["advanced"] and recovery["replayed"] and audit["replayed"] and
            h["first"] == first["head"] and h["head"] == last["head"], "unconfirmed recovery")
    c, v = first["client"], last["client"]
    require(c["transport"] == "codex-app-server" and c["role"] == "adapter" and v["role"] == "vim"
            and c["port"] == 0 and v["port"] == 1 and c["connection"] != v["connection"]
            and c["denied"] == 0 and v["denied"] == 1 and len(c["events"]) == 1 and len(v["events"]) == 5
            and all(a["authentication"] == "os-ucred+peerpid" and a["bootstrapConfined"] for a in [c, v]),
            "unconfirmed handoff")
    require(v["events"][0] == dict(request=sha(h["denied"].encode()), reply=sha(h["refusal"].encode()),
                                   ok=False, sequence=1, revision=1), "changed refusal")
    a, b = tool_roles(c), tool_roles(v)
    require(set(a) == {1, 2} and set(b) == {1, 2, 3} and b.count(3) == 3, "unexpected tool roles")
    tables = c["handles"] + v["handles"]
    require([v[0] for v in tables] == ["serve", "adapter-control", "relay", "serve", "editor-control"],
            "missing handoff snapshot")
    events = c["events"] + v["events"][1:]
    require(len(data["records"]) == len(data["pages"]) == 6 and len(data["replies"]) == 5,
            "incomplete record")
    out = {"codex": c["connection"].encode(), "vim": v["connection"].encode(),
           "deny": h["denied"].encode(), "refusal": h["refusal"].encode(),
           "inventory": encode([pins, pins, cert["graph"]]), "suite": data["suite"].encode(),
           "handles": encode(tables), "codexTools": encode(c["toolTrace"]), "vimTools": encode(v["toolTrace"]),
           "install": stats["install"].encode(), "build": stats["build"].encode()}
    prev, parent, prior, material = ZERO, ZERO, None, []
    for i, (row, page) in enumerate(zip(data["records"], data["pages"], strict=True)):
        pin = sha(page.encode())
        require(parse(row) == dict(seq=i, previous=prev, page=pin, origin=audit["witness"]["origin"],
                                   parent=parent), "broken witness lineage")
        p = parse(page)
        hist = p[2]
        require(p[0] == prev and p[1] == (ZERO if i == 0 else c["connection"] if i == 1 else v["connection"])
                and len(flatten(hist[1])) == len(flatten(hist[2])) == i and
                hist[0][1:4] == [stats["install"], data["suite"], pins[12]]
                and hist[0][4] == digest([deps, audit["witness"]["origin"]]) and hist[0][5] == 3,
                "unbound page, deployment or peer")
        out[f"page{i}"], out[f"pin{i}"] = page.encode(), pin.encode()
        if i:
            msg = selection(prior, pin, page.encode(), data["suite"])
            reply = data["replies"][i-1]
            op = ["select", prev, i, pin, page, reply]
            require(events[i-1] == dict(request=sha(msg[1][3].encode()), reply=sha(reply.encode()),
                                          ok=True, revision=i, sequence=i), "substituted input or output")
            material.append([msg, op])
            out[f"cmd{i}"], out[f"reply{i}"] = encode(op), reply.encode()
            out[f"entry{i}"], out[f"frame{i}"] = encode(flatten(hist[1])[-1]), encode(flatten(hist[2])[-1])
            if i == 4:
                out["run"] = p[3][0][6].encode()
        else:
            policy = bounded(ROOT / "AGENT-PROTOCOL.md")
            start = bounded(EXAMPLE / "source/src/add.py")
            require(sha(policy) == POLICY and hist[3] == [
                dict(key="AGENT-PROTOCOL.md", version=0, text=policy.decode()),
                dict(key="src/add.py", version=0, text=start.decode())], "not the synthetic workspace")
            out.update(policy=policy, start=start, epoch=hist[0][0]["epoch"].encode(),
                       tools=pins[12].encode(), deps=hist[0][4].encode(), spec=hist[0][2].encode())
        prev, parent, prior = pin, sha(row.encode()), p
    require(digest(material) == h["selections"] and parent == audit["witness"]["slot"]
            and prev == h["head"], "grant, page or final selector changed")
    return out


def inputs(path):
    return {f.name: measure(f) for f in path.iterdir()}


def replay(src, expected):
    meta = pinned(src / "evidence.json", expected)
    require(meta["schema"] == "agentcode/owner-observation/1" and meta["template"] == measure(TEMPLATE)
            and meta["sources"] == verify_l1.sources() and meta["roots"] == ROOTS
            and meta["proof"]["sha256"] == measure(src / "observation.ndjson"), "source or proof changed")
    data = pinned(src / "observations.json", meta["observation"])
    derived = projections(data)
    require(meta["acceptance"] == digest(data["acceptance"]) and
            inputs(src / "data") == meta["inputs"] == {k: sha(v) for k, v in derived.items()},
            "derived data changed")
    return data


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--capture", type=Path)
    source.add_argument("--replay", type=Path)
    parser.add_argument("--expect-results")
    parser.add_argument("--installation", type=Path)
    parser.add_argument("--expect-install")
    parser.add_argument("--expect-evidence")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out, base = absolute(args.out), absolute(args.capture or args.replay)
    disjoint(out, base)
    disjoint(out, ROOT)
    if args.replay:
        if not args.expect_evidence or args.installation or args.expect_install or args.expect_results:
            parser.error("--replay requires only --expect-evidence and --out")
        data = replay(base, fingerprint(args.expect_evidence))
    else:
        if not args.installation or not args.expect_install or not args.expect_results or args.expect_evidence:
            parser.error("--capture requires --installation, --expect-install and --expect-results")
        pins = {k: sha(v) for k, v in bootstrap.sources().items()}
        settings = installation.Settings(args.installation, args.expect_install, pins)
        disjoint(out, settings.directory, settings.release)
        data = capture(base, fingerprint(args.expect_results), settings)
        require(digest(data["acceptance"]) == args.expect_results, "noncanonical receipt")
    raw = projections(data)
    newdir(out)
    folder = out / "data"
    newdir(folder)
    for name, content in raw.items():
        fresh(folder / name, content)
    fresh(out / "observations.json", encode(data))
    before = {name: sha(b) for name, b in raw.items()}
    require(inputs(folder) == before, "capture changed")
    with tempfile.TemporaryDirectory(prefix="l1-owner-proof-") as tmp:
        result = check_proof(folder, out, Path(tmp).resolve(), template=TEMPLATE, roots=ROOTS, owner=True)
    require(inputs(folder) == before and measure(out / "observations.json") == digest(data)
            and result["template"] == measure(TEMPLATE), "proof inputs changed")
    meta = dict(schema="agentcode/owner-observation/1", acceptance=digest(data["acceptance"]),
                inputs=before, observation=digest(data), **result)
    pin = digest(meta)
    if args.replay:
        require(pin == args.expect_evidence and measure(base / "evidence.json") == pin, "different proof")
    fresh(out / "evidence.json", encode(meta))
    print("Owner evidence " + pin, flush=True)


if __name__ == "__main__":
    main()
