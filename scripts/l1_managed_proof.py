#!/usr/bin/env python3
"""Prove the measured Codex, Vim, Sublime Text and cross-client sessions.

All variable proof inputs are treated as data. The local template alone is
Lean source. Device numbers, model weights, paths and identity files never
enter the portable observations. Observation and hash authentication remain
explicit trust assumptions. Do not feed real user projects to this fixture.
"""
import argparse
import os
from pathlib import Path
import tempfile

import l1_workspace as bootstrap
import verify_l1
from l1_deploy import ROOT, require, sha
from l1_managed_acceptance import Tests, repository_project
from l1_managed import installation, publication
from l1_managed.common import compact, digest, encode, parse, shape
from l1_managed.storage import (POLICY, POLICY_NAME, VACANT, absolute, bounded,
                                disjoint, fingerprint, fresh, locked, newdir, pinned, reconstruct)
from l1_managed.vault import Vault
from l1_run_proof import check_proof

TEMPLATE = ROOT / "scripts/l1_managed_observation.lean.in"
ACCESS = ROOT / "scripts/l1_managed_access.lean.in"
ACCESS_ROOTS = ["AgentGuard.L1.Runtime.ManagedObservation.Access." + name for name in (
    "cannot_change_unread", "reread_between", "no_consecutive_changes",
    "first_client_cannot_delegate", "precise_read", "actual_reply", "actual_permission",
)]
SAMPLES = {
    "codex": "test_codex_local_inference",
    "move": "test_codex_local_rename",
    "batch": "test_codex_app_server_batch_protocol",
    "vim": "test_vim_and_xcode_clangd",
    "sublime": "test_installed_sublime_app",
    "handoff": "test_handoff_codex_to_installed_editor",
    "repository": "test_repository_config",
    "program": "test_repository_handoff",
}
THEOREMS = [
    "installation", "codex", "vim", "sublime", "handoff", "materialized", "published",
    "unread", "no_early_seal", "wrong_version", "wrong_receipt", "no_reuse",
    "wrong_tree", "case_count", "no_raw_authority", "move", "batch", "batch_denials",
    "all_replies", "refused_empty", "missing_reply", "wrong_install", "wrong_answer", "move_reads",
    "move_unique", "handoff_retired", "wrong_handoff",
    "repository", "repository_replies", "repository_refusal", "repository_materialized",
    "program", "program_replies", "program_refusal", "program_materialized", "program_authority",
]
ROOTS = ["AgentGuard.L1.Runtime.ManagedObservation." + name for name in THEOREMS]
FIXTURES = ROOT / "examples/l1-managed"
KEYS = {"codex": "src/add.py", "vim": "src/sample.c", "sublime": "src/sample.c",
        "handoff": "src/add.py", "move": "src/notes.txt", "batch": "src/add.py",
        "repository": "sdk/typescript/tsconfig.json", "program": "scripts/live/relay.py"}
REPOSITORY_FILES = {"repository": "scripts/live/relay.py", "program": "scripts/live/handoff.py"}
OUTPUTS = {"src/add.py": "def add(a, b):\n    return a + b\n", "src/sample.c": "int main() { return 0; }\n",
           "src/notes.txt": "reviewed note\n"}


def validate_stats(stats, build, install):
    names = sorted(name for name in dir(Tests) if name.startswith("test_"))
    require(stats["install"] == install and stats["build"] == build and
            stats["failures"] == stats["errors"] == stats["skipped"] == 0 and
            stats["selected"] == names and stats["tests"] == len(names) and
            set(stats["witnesses"]) == set(SAMPLES.values()), "incomplete acceptance")


def capture(settings, tests, results):
    """Re-measure the live installation. The head and client log pins come
    from the separately retained acceptance receipt, never the subject volume."""
    stats = pinned(tests / "result.json", fingerprint(results))
    validate_stats(stats, settings.build, settings.install)
    settings.recheck()
    options = settings.expected["options"]
    source = {k: bootstrap.sha(v) for k, v in bootstrap.sources().items()}
    live = installation.inventory(options, settings.directory, source, installation.tools(options, settings.directory))
    require(digest(live) == settings.install, "capture installation changed")
    data = dict(install=settings.install, build=settings.build, pins=settings.expected["pins"],
                seen=live["pins"], dependencies=live["dependencies"], acceptance=stats,
                permissions=parse(bounded(installation.PERMISSIONS)), sessions={})
    for name, folder in SAMPLES.items():
        path = tests / folder
        key = KEYS[name]
        dest = "archive/notes.txt" if name == "move" else key
        witness = stats["witnesses"][folder]
        v = Vault(settings, path / "private", path / "operator")
        with locked(v.volume, v.control):
            v.load(witness["head"])
            summary = v.audit()
            require(summary["stopped"] and summary["tested"] and
                    summary["published"] == (name == "codex"), "unsealed observation")
            origin = ROOT if name in REPOSITORY_FILES else path / "source"
            row = dict(history=v.transcript(), source=bounded(origin / key).decode(),
                       live=bounded(v.engine.live / dest).decode(), visible=bounded(v.tree / dest).decode(),
                       trace=pinned(path / "actions.json", witness["trace"]),
                       clients=pinned(path / "client.json", witness["client"]),
                       receipt=v.state["test"], snapshot=summary["snapshot"], head=v.pin)
            if name in REPOSITORY_FILES:
                helper = REPOSITORY_FILES[name]
                row["unchanged"] = bounded(v.tree / helper).decode()
                require(row["unchanged"] == bounded(v.engine.live / helper).decode(), "changed helper")
            if name == "batch":
                row["original"] = bounded(path / "source/notes.txt").decode()
                row["moved"] = bounded(v.tree / "docs/new.txt").decode()
            if name == "codex":
                event = v.state["event"]
                offer = pinned(v.control / ("offer-" + event["approval"]), event["approval"])
                ref, seen = publication.bindings(v, offer, recovering=True)
                seen["head"] = v.state["previous"]
                raw = publication.git(v, "cat-file", "blob", ref + ":" + key)
                require(publication.git(v, "cat-file", "blob", ref + ":" + POLICY_NAME)
                        == bounded(ROOT / POLICY_NAME), "wrong policy blob")
                row["git"] = dict(approved=publication.fields(offer), observed=publication.fields(seen),
                                  now=event["authorized"], actual=ref, blob=raw.decode(),
                                  approval=event["approval"])
            require(summary == v.audit(), "observation raced with resource change")
            data["sessions"][name] = row
    settings.recheck()
    return data


def exchanges(name, row, entries, frames, total):
    """Independently reconstruct public results from the corresponding prefixes.
    Lean also decodes every raw response using the production output guard."""
    shared = name == "handoff" or name in REPOSITORY_FILES
    clients = row["clients"] if shared else [row["clients"]]
    expected_clients = ["codex", "vim"] if shared else [
        "codex" if name in ("batch", "move") else name]
    require([c["client"] for c in clients] == expected_clients, "unexpected client order")
    for client in clients:
        if client["client"] == "codex":
            controls = client["controls"]
            resources = {"object", "ledger", "anchor", "generation", "witness", "definition", "release", "git"}
            checks = {(p["resource"], p["operation"], p["allowed"]) for p in controls}
            expected = {(k, op, k == "scratch") for k in resources | {"scratch"}
                        for op in ("fs/readFile", "fs/writeFile")}
            require(len(controls) == 19 and checks == expected | {("process", "command/exec", False)},
                    "missing Codex controls")
        else:
            require(client["peer"] == "credentials+live-pid" and len(client["controls"]) == 8,
                    "unidentified editor")
    observed = [e for c in clients for e in c["events"] if "ok" in e]
    require(len(observed) == len(row["trace"]), "lost exchange")
    revision = 0
    denied, replies = [], []
    for item, event in zip(row["trace"], observed, strict=True):
        raw, response, port = item["raw"], item["reply"], item["port"]
        packet = parse(raw)
        action = packet["action"]
        require(event["packet"] == digest(packet) and event["reply"] == digest(response)
                and event["op"] == action["op"] and packet["revision"] == revision
                and event["ok"] is response["ok"], "client trace mismatch")
        value = None
        if response["ok"]:
            entry = entries[len(replies)]
            changes = action["changes"] if action["op"] == "batch" else [action]
            width = sum(2 if x["op"] == "rename" else 1 for x in changes)
            suffix = frames[revision:revision + width]
            require(entry[0] == port and entry[2] == raw and len(suffix) == width > 0
                    and all(f["base"] == revision + i and f["port"] == port for i, f in enumerate(suffix)),
                    "unbound accepted packet")
            if action["op"] in ("read", "edit", "test", "stop"):
                require(suffix[0]["source"] == {"agent": action}, "changed operation")
            if action["op"] == "read":
                prefix = reconstruct(row["history"][0][0], frames[:revision])
                value = next(x for x in prefix if x["key"] == action["key"])
                if value["text"] == VACANT:
                    value["text"] = None
            elif action["op"] == "test":
                value = {"executed": total}
            revision += width
            replies.append(compact(response))
        else:
            denied.append((port, raw, compact(response)))
        expected = dict(id=packet["id"], ok=response["ok"], revision=revision, result=value,
                        stopped=bool(response["ok"] and action["op"] == "stop"))
        require(encode(response) == encode(expected) and event["revision"] == revision, "unbound response")
    sizes = dict(codex=(4, 4), vim=(4, 4), sublime=(5, 5), handoff=(5, 5), move=(5, 6),
                 batch=(10, 12), repository=(5, 5), program=(5, 5))
    require(revision == len(frames) and len(replies) == len(entries) and
            (len(entries), len(frames)) == sizes[name], "unexpected accepted count")
    reasons = {"codex": [], "sublime": [], "move": [], "batch": [(0, "edit"), (0, "batch")],
               "vim": [(0, "test"), (0, "stop")], "handoff": [(1, "edit")],
               "repository": [(1, "edit")], "program": [(1, "edit")]}
    require([(p, parse(raw)["action"]["op"]) for p, raw, _ in denied] == reasons[name], "unexpected refusal")
    return replies, [(raw, reply) for _, raw, reply in denied]


def project(name, key, policy):
    if name in REPOSITORY_FILES:
        target, helper, originals, reviewed, config = repository_project(name == "repository")
        require(target == key and helper == REPOSITORY_FILES[name] and originals[POLICY_NAME] == policy,
                "unreviewed project")
        before = [dict(key=k, text=originals[k].decode(), version=0) for k in config["files"]]
        after = [dict(o) for o in before]
        after[1].update(text=reviewed, version=1)
        return config, originals[key].decode(), before, after
    config_name = "clangd" if key.endswith(".c") else "move" if name == "move" else "python"
    config = parse(bounded(FIXTURES / (config_name + ".json")))
    source = bounded(FIXTURES / "source" / key).decode()
    before = [dict(key=POLICY_NAME, text=policy.decode(), version=0), dict(key=key, text=source, version=0)]
    if name == "batch":
        before.append(dict(key="notes.txt", text="原始\n", version=0))
        config["vacant"] = ["docs/new.txt", "scratch.txt"]
    before += [dict(key=k, text=VACANT, version=0) for k in config["vacant"]]
    after = [dict(o) for o in before]
    after[1].update(text=OUTPUTS[key], version=1)
    if name == "move":
        after[1]["text"] = VACANT
        after[2].update(text=source, version=1)
    if name == "batch":
        after[2].update(text=VACANT, version=1)
        after[3].update(text=before[2]["text"], version=1)
        after[4]["version"] = 2
    return config, source, before, after


def projections(data):
    """The same exact typed inputs are checked on capture and offline replay."""
    shape(data, "build", "install", "permissions", "pins", "seen", "dependencies", "acceptance", "sessions")
    shape(data["sessions"], *SAMPLES)
    build, install = fingerprint(data["build"]), fingerprint(data["install"])
    stats = data["acceptance"]
    validate_stats(stats, build, install)
    pins = data["pins"]
    host = {k: bootstrap.sha(v) for k, v in bootstrap.sources().items()}
    require(digest(host) == pins[2] and pins == data["seen"], "host or observed measurements changed")
    policy = bounded(ROOT / POLICY_NAME)
    require(bootstrap.sha(policy) == POLICY == pins[0] and pins[1] == build and len(pins) == 15
            and data["permissions"] == parse(bounded(installation.PERMISSIONS))
            and pins[11] == sha(installation.PERMISSIONS), "invalid enrollment evidence")
    out = {"policy": policy, "install": install.encode(), "build": build.encode(),
           "pins": encode(pins), "seen": encode(data["seen"]), "plan": encode(data["permissions"])}
    sessions, runs = set(), set()
    for name, key in KEYS.items():
        row = data["sessions"][name]
        witness = stats["witnesses"][SAMPLES[name]]
        require(witness == dict(head=fingerprint(row["head"]), trace=digest(row["trace"]),
                                client=digest(row["clients"])), "observation receipt mismatch")
        scope, batches, chunks, objects, passed, spent, stopped = row["history"]
        setup, measured, suite, tools, deps, total = scope
        config, source, before, expected_after = project(name, key, policy)
        expected = dict(epoch=fingerprint(setup["epoch"]), artifact=POLICY_NAME, files=before,
                        checks=[dict(key=POLICY_NAME, expected=policy.decode())], branches=[], hosts=[])
        require(setup == expected and row["source"] == source and measured == install
                and deps == data["dependencies"] and setup["epoch"] not in sessions
                and suite == digest(config["tests"]) and tools == pins[12] and total == len(config["tests"]),
                "unexpected proof fixture")
        sessions.add(setup["epoch"])
        expected_spent = dict(codex=2, handoff=3, sublime=3, vim=2, move=4, batch=10, repository=3, program=3)
        expected_text = expected_after[2 if name == "move" else 1]["text"]
        require(objects == expected_after and row["visible"] == row["live"] == expected_text
                and row["snapshot"] == digest(objects) and spent == expected_spent[name]
                and stopped is True, "unexpected final state")
        receipt = row["receipt"]
        run = fingerprint(receipt["run"])
        require(run not in runs, "reused run identity")
        runs.add(run)
        challenge = [setup["epoch"], POLICY, install, suite, tools, deps, run, total, objects]
        require(passed == [run, list(range(total)), 0] and receipt["scope"] == digest(challenge)
                and receipt["indices"] == passed[1] and receipt["status"] == 0, "rebound test")
        require(len(chunks) == len(batches) == 1, "unexpected grouping")
        entries, frames = batches[0], chunks[0]
        replies, denied = exchanges(name, row, entries, frames, total)
        if name in REPOSITORY_FILES:
            for i, reply in enumerate(replies):
                out[f"{name}-r{i}"] = reply.encode()
            require(row["unchanged"] == before[2]["text"], "unrelated module changed")
            out[name + "-helper"] = before[2]["text"].encode()
            out[name + "-unchanged"] = row["unchanged"].encode()
        else:
            out[name + "-replies"] = encode(replies)
        if name == "batch":
            require(row["original"] == row["moved"] == before[2]["text"], "renamed bytes changed")
            out["batch-original"] = row["original"].encode()
            out["batch-moved"] = row["moved"].encode()
        require(all(e[3] is None for e in entries[:-2]) and entries[-2][3] == entries[-1][3] == passed,
                "unexpected test provenance")
        for label, value in (("before", source), ("after", row["visible"]), ("live", row["live"]),
                             ("epoch", setup["epoch"]), ("run", run), ("suite", suite),
                             ("tools", fingerprint(tools)), ("deps", fingerprint(deps))):
            out[name + "-" + label] = value.encode()
        for i, entry in enumerate(entries):
            out[f"{name}-e{i}"] = encode(entry)
        for i, frame in enumerate(frames):
            out[f"{name}-f{i}"] = encode(frame)
        for i, (raw, reply) in enumerate(denied):
            out[f"{name}-d{i}"] = raw.encode()
            out[f"{name}-refusal{i}"] = reply.encode()
        if name == "codex":
            git = row["git"]
            c = git["approved"]
            fields = ("repository", "ref", "old", "commit", "tree", "parents", "policy", "build",
                      "head", "run", "operator", "token", "issued", "expiry", "objects")
            require(c == git["observed"] and git["actual"] == c[3] and git["blob"] == OUTPUTS[key]
                    and git["approval"] == digest(dict(zip(fields, c, strict=True)))
                    and c[-1] == objects and c[6:8] == [POLICY, install] and c[9] == run, "wrong local candidate")
            for label in ("approved", "observed"):
                out["git-" + label] = encode([*git[label][:-1], []])
            out["git-blob"] = git["blob"].encode()
            out["git-ref"] = fingerprint(git["actual"]).encode()
            out["git-time"] = str(git["now"]).encode()
    return out


def validate_basis(folder, previous, data, inputs):
    """Bind the derivation to the exact original 36-root certificate.
    The verifier re-proves those roots along with the access corollaries."""
    info = verify_l1.inventory(folder / "observation.ndjson", set(ROOTS))
    verify_l1.check_runtime(info)
    basis = dict(build=data["build"], install=data["install"], acceptance=digest(data["acceptance"]),
                 inputs=inputs, observation=digest(data), sources=verify_l1.sources(),
                 template=sha(TEMPLATE), roots=ROOTS, counterexamples={}, proof=info)
    require(encode(basis) == encode(previous), "different managed proof basis")


def access_template(base):
    # Both pieces of code are part of the reviewed verifier. No path or
    # source text from a captured run is allowed to supply a proof script.
    location = base / "Access.lean"
    source = bounded(TEMPLATE) + b"\n" + bounded(ACCESS)
    fresh(location, source)
    return location


def prove(args):
    out = absolute(args.out)
    others = [ROOT, absolute(args.replay or args.capture)]
    if args.installation:
        others.append(absolute(args.installation))
    for existing in others:
        disjoint(out, existing)
    newdir(out)
    if args.replay:
        src = absolute(args.replay)
        previous = pinned(src / "evidence.json", fingerprint(args.expect_evidence))
        require(previous["template"] == sha(TEMPLATE) and previous["proof"]["sha256"]
                == sha(src / "observation.ndjson"), "changed template or proof")
        data = pinned(src / "observations.json", previous["observation"])
    else:
        pins = {k: bootstrap.sha(v) for k, v in bootstrap.sources().items()}
        settings = installation.Settings(args.installation, args.expect_install, pins)
        data = capture(settings, absolute(args.capture), args.expect_results)
    inputs = out / "data"
    newdir(inputs)
    fresh(out / "observations.json", encode(data))
    for name, raw in projections(data).items():
        fresh(inputs / name, raw)
    before = {p.name: sha(p) for p in inputs.iterdir()}
    if args.replay:
        require(before == previous["inputs"] == {p.name: sha(p) for p in (src / "data").iterdir()},
                "changed evidence files")
    if args.derive_access:
        validate_basis(src, previous, data, before)
    with tempfile.TemporaryDirectory(prefix="l1-managed-proof-") as work:
        base = Path(work).resolve()
        template = access_template(base) if args.derive_access else TEMPLATE
        roots = ROOTS + ACCESS_ROOTS if args.derive_access else ROOTS
        result = check_proof(inputs, out, base, template=template, roots=roots, managed=True)
    require(before == {p.name: sha(p) for p in inputs.iterdir()} and
            sha(out / "observations.json") == digest(data), "capture changed")
    meta = dict(build=data["build"], install=data["install"], acceptance=digest(data["acceptance"]),
                inputs=before, observation=digest(data), **result)
    if args.derive_access:
        require(result["template"] == bootstrap.sha(bounded(TEMPLATE) + b"\n" + bounded(ACCESS))
                and sha(src / "evidence.json") == args.expect_evidence, "access proof inputs changed")
        meta["basis"] = args.expect_evidence
        pin = digest(meta)
        if args.expect_access is not None:
            require(pin == args.expect_access, "access proof digest mismatch")
        fresh(out / "access.json", encode(meta))
        print(f"Access evidence {pin}", flush=True)
    else:
        pin = digest(meta)
        if args.replay:
            require(pin == args.expect_evidence, "regenerated proof disagrees with observation")
        fresh(out / "evidence.json", encode(meta))
        print(f"Managed evidence {pin}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--capture", type=Path, help="directory of a full managed acceptance run")
    source.add_argument("--replay", type=Path, help="independently pinned offline proof")
    parser.add_argument("--installation", type=Path)
    parser.add_argument("--expect-install")
    parser.add_argument("--expect-evidence")
    parser.add_argument("--expect-results", help="independent acceptance digest printed by the test runner")
    parser.add_argument("--derive-access", action="store_true",
                        help="derive seven access theorems from a pinned --replay run")
    parser.add_argument("--expect-access", help="independent digest of a previous access derivation")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.derive_access and not args.replay:
        parser.error("--derive-access requires --replay and --expect-evidence")
    if args.expect_access is not None:
        if not args.derive_access:
            parser.error("--expect-access requires --derive-access")
        fingerprint(args.expect_access)
    if args.capture and (not args.installation or not args.expect_install or not args.expect_results
                         or args.expect_evidence):
        parser.error("--capture needs --installation, --expect-install and --expect-results")
    if args.replay and (not args.expect_evidence or args.installation or args.expect_install or args.expect_results):
        parser.error("--replay needs only --expect-evidence and --out")
    os.umask(0o077)
    prove(args)


if __name__ == "__main__":
    main()
