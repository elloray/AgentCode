#!/usr/bin/env python3
"""Read back every selected page of the synthetic owner acceptance suite.

The operator pins the capture and supplies a separately trusted kernel.
No executable, path to an executable or Lean text comes from the capture.
Only the original synthetic fixtures are supported. This replay checks
decisions, not a second execution of editors, Python tests or the OS.
"""
import argparse
from collections import Counter
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from l1_owner_proof import receipt
from l1_owner_acceptance import CONTRACT, LAYOUT, flatten, invoke_with_input, read, selection, tool_roles
from l1_deploy import require
from l1_managed.common import digest, encode, measure, parse, sha
from l1_managed.storage import POLICY, absolute, bounded, fingerprint, fresh, newdir, pinned

CASES = {"budget-limit", "forbidden", "handoff", "lost-summary", "model-fix", "model-move",
         "native-sublime", "native-vim", "repo-config", "repo-module", "two-volume", "untrusted"}
ZERO = "0" * 64
FORMAT = "agentcode/owner-cases/1"


def sample(src, witness, volume, head, transfer=False):
    files = sorted(src.glob("[0-9][0-9].json" if transfer else "[0-9][0-9]-*.json"))
    reports = [read(path) for path in files]
    # Drop paths and operator-only publication material, including the
    # origin's machine-local directory identities. Keep its commitment.
    reports = [r for r in reports if r["operation"] in ("owner-init", "owner-serve", "owner-attest")]
    final = reports[-1]
    require(final["operation"] == "owner-attest" and final["head"] == head and
            type(final["sequence"]) is int and 0 <= final["sequence"] <= 1024, "incomplete audit")
    origin = pinned(volume / "origin", final["witness"]["origin"])
    require(origin["deploy"] == digest(final["attestation"]), "deployment identity")
    slots = [bounded(witness / f"slot-{i:04d}") for i in range(final["sequence"] + 1)]
    pages = [bounded(volume / fingerprint(parse(slot)["page"])) for slot in slots]
    return dict(reports=reports, suite=origin["suite"],
                records=[s.decode() for s in slots], pages=[p.decode() for p in pages])


def capture(base, witness, expected, out, transfers=None):
    stats = pinned(base / "results.json", expected)
    receipt(stats)
    require(set(stats["heads"]) == CASES, "unexpected acceptance cases")
    require(not out.is_relative_to(base) and not out.is_relative_to(witness) and
            (transfers is None or not out.is_relative_to(transfers)), "keep cases outside the inputs")
    newdir(out)
    cases = {}
    for key in sorted(CASES):
        src = base / key
        w = (witness if key == "two-volume" else src) / ("witness-" + key)
        data = sample(src, w, src / "pages", stats["heads"][key])
        cases[key] = digest(data)
        fresh(out / (key + ".json"), encode(data))
    stress = []
    if transfers:
        for i, row in enumerate(read(transfers / "results.json"), 1):
            require(row["round"] == i <= 256, "unexpected transfer")
            src = transfers / str(i)
            data = sample(src, src / "witness", src / "volume", row["head"], True)
            stress.append([row, digest(data)])
            fresh(out / f"transfer-{i}.json", encode(data))
    index = dict(schema=FORMAT, acceptance=stats, cases=cases, transfers=stress)
    fresh(out / "cases.json", encode(index))
    print("Owner cases", digest(index))


def verify_case(kernel, data, head, build, install, connections, *, transfer=False, lost=False):
    def ask(value, mode="--l1-owner"):
        return invoke_with_input(kernel, mode, encode(value))

    init, *clients, final = data["reports"]
    cert = final["attestation"]
    pins = cert["pins"]
    require(cert["policy"] == pins[0] == POLICY and cert["build"] == pins[1] == build and
            cert["install"] == install and cert["contract"] == read(CONTRACT) and
            cert["graph"] == read(LAYOUT) and pins[11] == measure(LAYOUT) and
            ask([pins, pins, cert["graph"]], "--l1-owner-inventory") is True, "deployment mismatch")
    require(init["operation"] == "owner-init" and init["sequence"] == 0 and
            final["operation"] == "owner-attest" and final["replayed"] is True and
            final["head"] == head and final["sequence"] + 1 == len(data["pages"]) == len(data["records"]),
            "wrong endpoints")
    for report in data["reports"]:
        n = report["sequence"]
        require(report["deployment"] == digest(cert) and report["install"] == install and
                report["build"] == build and 0 <= n < len(data["pages"]) and
                report["head"] == sha(data["pages"][n].encode()), "changed report")
        history = parse(data["pages"][n])[2]
        require(report["revision"] == len(flatten(history[2])) and
                [report["spent"], report["tested"], report["stopped"]] ==
                [history[5], history[4] is not None, history[6]], "wrong state")
    pending = {}
    counts = Counter(clients=len(clients), frames=final["revision"])
    for report in clients:
        c = report["client"]
        peer = fingerprint(c["connection"])
        require(report["operation"] == "owner-serve" and peer not in connections and
                c["authentication"] == "os-ucred+peerpid" and c["bootstrapConfined"] and
                c["role"] in ("vim", "sublime", "adapter"), "client mismatch")
        connections.add(peer)
        tool_roles(c)
        roles = ["serve", "adapter-control", "relay"] if c["role"] == "adapter" else ["serve", "editor-control"]
        require([r[0] for r in c["handles"]] == roles and
                all(ask(r, "--l1-owner-handles") is True for r in c["handles"]), "handle mismatch")
        denied = 0
        for e in c["events"]:
            if e.get("op") == "diagnostics":
                require(type(e["count"]) is int and 0 <= e["count"] <= 32, "invalid diagnostic count")
                continue
            fingerprint(e["request"])
            fingerprint(e["reply"])
            if e["ok"] is False:
                denied += 1
            else:
                n = e["sequence"]
                require(e["ok"] is True and n not in pending and 0 < n <= report["sequence"], "duplicate grant")
                pending[n] = (peer, c["port"], e)
        require(c["denied"] == denied, "wrong refusal count")
        counts["denials"] += denied
    previous, parent, prior = ZERO, ZERO, None
    for i, (row, raw) in enumerate(zip(data["records"], data["pages"], strict=True)):
        pin = sha(raw.encode())
        require(parse(row) == dict(seq=i, previous=previous, page=pin, parent=parent,
                                   origin=final["witness"]["origin"]), "broken witness")
        page = parse(raw)
        hist = page[2]
        entries = flatten(hist[1])
        require(page[0] == previous and len(entries) == i and
                hist[0][1:4] == [install, data["suite"], pins[12]], "changed history")
        require(ask(["history", hist], "--l1-managed") is True, "invalid owner history")
        if i == 0:
            require(page[1] == ZERO and not hist[2] and hist[4:] == [None, 0, False] and
                    hist[3] == hist[0][0]["files"], "wrong initial page")
        else:
            query = selection(prior, pin, raw.encode(), data["suite"])
            if not lost:
                # Supply the independently recorded peer and port, as
                # ReadBack::certify does on the live service. Never accept
                # the page's own connection as its authentication.
                require(i in pending, "missing client grant")
                peer, port, event = pending.pop(i)
                query[1][1], query[1][2] = port, peer
            grant = ask(query)
            require(type(grant) is list and len(grant) == 6 and
                    grant[:5] == ["select", previous, i, pin, raw], "selection not reproduced")
            if lost:
                # The lost-summary fault removes the client report, not a
                # selected page. No delivery can be inferred for this pair.
                require(i <= 2 and i not in pending, "unexpected unreported outcome")
                counts["noSummary"] += 1
            else:
                require(page[1] == peer and entries[-1][0] == port and
                        event == dict(ok=True, request=sha(query[1][3].encode()), reply=sha(grant[5].encode()),
                                      sequence=i, revision=len(flatten(hist[2]))), "changed request or reply")
                counts["grants"] += 1
        previous, parent, prior = pin, sha(row.encode()), page
    require(not pending and previous == head and parent == final["witness"]["slot"], "unmatched events")
    if lost:
        require(final["sequence"] == 2 and counts["noSummary"] == 2, "wrong lost-summary history")
    if transfer:
        first, second = [r["client"] for r in clients]
        wire = '{"id":1,"action":{"version":0,"key":"src/add.py","op":"edit","text":"blocked"},"revision":1}'
        refusal = ask(["deny", 1, 1])
        require(first["role"] == second["role"] == "vim" and [first["port"], second["port"]] == [0, 1]
                and second["events"][0] == dict(request=sha(wire.encode()), reply=sha(refusal[1].encode()),
                                                ok=False, sequence=1, revision=1)
                and counts == Counter(clients=2, grants=5, frames=5, denials=1)
                and final["tested"] and final["stopped"] and final["spent"] == 3 and
                hist[3][1]["text"] == "def add(a, b):\n    return a + b\n", "transfer changed")
    return counts


def replay(src, expected, kernel, kernel_pin):
    require(measure(kernel) == fingerprint(kernel_pin), "changed kernel")
    require(not kernel.is_relative_to(src), "keep the trusted kernel outside the input")
    index = pinned(src / "cases.json", expected)
    stats = index["acceptance"]
    receipt(stats)
    require(index["schema"] == FORMAT and set(index["cases"]) == set(stats["heads"]) == CASES and
            len(index["transfers"]) <= 256, "unexpected bundle")
    connections = set()
    counts = Counter()
    for key in sorted(CASES):
        data = pinned(src / (key + ".json"), index["cases"][key], 64 << 20)
        counts += verify_case(kernel, data, stats["heads"][key], stats["build"], stats["install"],
                              connections, lost=key == "lost-summary")
    require(all(counts[k] == stats[k] for k in ("clients", "grants", "denials")) and
            counts["noSummary"] == 2, "wrong case totals")
    print("Owner suite", dict(counts), flush=True)
    extra = Counter()
    for i, (row, pin) in enumerate(index["transfers"], 1):
        require(row["round"] == i and row["build"] == stats["build"], "transfer mismatch")
        data = pinned(src / f"transfer-{i}.json", pin)
        extra += verify_case(kernel, data, row["head"], stats["build"], row["install"],
                             connections, transfer=True)
    if extra:
        print("Additional transfers", dict(extra))
    require(measure(kernel) == kernel_pin, "kernel changed while replaying")
    print("Rechecked", counts["grants"] + counts["noSummary"] + extra["grants"], "selected pages")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_subparsers(dest="action", required=True)
    c = action.add_parser("capture", help="copy only synthetic histories from a complete --owner acceptance")
    c.add_argument("--tests", type=Path, required=True)
    c.add_argument("--witness-base", type=Path, required=True)
    c.add_argument("--expect-results", required=True)
    c.add_argument("--out", type=Path, required=True)
    c.add_argument("--transfers", type=Path, help="optional directory produced by the lab's vim-transfer.py")
    r = action.add_parser("replay", help="compare selected bytes and replies against a trusted Lean executable")
    r.add_argument("--cases", type=Path, required=True)
    r.add_argument("--expect-cases", required=True)
    r.add_argument("--kernel", type=Path, required=True)
    r.add_argument("--expect-kernel", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use python3 -I -S -B")
    if args.action == "capture":
        capture(absolute(args.tests), absolute(args.witness_base), args.expect_results,
                absolute(args.out), absolute(args.transfers) if args.transfers else None)
    else:
        replay(absolute(args.cases), args.expect_cases, absolute(args.kernel), args.expect_kernel)


if __name__ == "__main__":
    main()
