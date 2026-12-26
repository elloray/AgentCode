#!/usr/bin/env python3
"""Check all L1 roots and optionally export their exact dependency closure."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1] / "kernel"
MODULE = "AgentGuard.L1.Runtime.Witness"
TRANSACTION = ROOT.parent / "proxy/src/deployment/ledger/program.rs"
OWNER_TX = ROOT.parent / "proxy/src/deployment/owner/program.rs"
TOOLS = OWNER_TX.parent / "tool_ops.rs"
STANDARD = {"propext", "Classical.choice", "Quot.sound"}
# Lean 4.37.1 primitives. Any new black box in the measured channel needs review.
RUNTIME_OPAQUE = {
    "String.Internal.append", "Lean.opaqueId",
    "_private.Init.Data.Iterators.Basic.0.Std.Internal.idOpaque",
    "_private.Init.WFExtrinsicFix.0.WellFounded.opaqueFix",
}
REQUIRED = {
    "Runtime.External.SessionPort.administration_retained",
    "Runtime.External.SessionPort.data_only",
    "Runtime.External.SessionPort.no_publish_instruction",
    "Runtime.External.SessionPort.no_management",
    "Runtime.External.SessionPort.roundtrip",
    "Runtime.External.SessionPort.exact",
    "Runtime.External.SessionPort.replay",
    "Runtime.External.DeviceStep.issued",
    "Runtime.External.Journal.interrupted",
    "Runtime.External.Journal.survives",
    "Runtime.External.Journal.split_freezes",
    "Runtime.External.Journal.one_survivor",
    "Runtime.External.Journal.no_second",
    "Runtime.External.DeviceStep.retained",
    "Runtime.External.Refinement.durable_selection",
    "Runtime.External.Refinement.lane_a",
    "Runtime.External.Refinement.ready_iff",
    "Runtime.External.DeviceStep.every_object",
    "Runtime.External.DeviceStep.refines",
    "Runtime.External.DeviceStep.protectedKey",
    "Runtime.External.DeviceStep.failed",
    "Runtime.External.Program.visible",
    "Runtime.External.Program.durable",
    "Runtime.External.Program.unambiguous",
    "Runtime.External.Program.drain_before_send",
    "Runtime.External.Native.changed",
    "Runtime.External.Native.revoked",
    "Runtime.External.Program.consume_before_issue",
    "Runtime.External.Router.reconcile",
    "Runtime.External.Journal.whole_restore",
    "Runtime.External.Journal.denied",
    "Runtime.External.Journal.confirmed",
    "Runtime.External.Control.closed_effect",
    "Runtime.External.Control.protected_asset",
    "Runtime.External.Control.surviving_voter",
    "Runtime.External.Admission.no_upgrade",
    "Runtime.External.Router.preflight",
    "Runtime.External.Registry.old_frame",
    "Runtime.External.Registry.revoked",
    "Runtime.External.Registry.durable_and_bounded",
    "Runtime.External.Effects.replay_blocked",
    "Runtime.External.EndToEnd.every_object",
    "Runtime.External.Concrete.changed",
    "Runtime.External.Protocol.voted",
    "Runtime.External.Router.private_vote",
    "Runtime.External.Control.one_correct",
    "Runtime.External.Control.no_fork",
    "Runtime.External.Ballot.one_record",
    "Runtime.External.Ballot.moving_failure",
    "Runtime.External.two_corrupt",
    "Runtime.External.Permit.decoded",
    "Runtime.External.Permit.footprint",
    "Runtime.External.Permit.returns",
    "Runtime.External.Permit.refines",
    "Runtime.External.Permit.arbitrary_compiler",
    "Runtime.External.ReceiverStep.issued",
    "Runtime.External.ReceiverStep.one_lane",
    "Runtime.External.ReceiverStep.refines",
    "Runtime.External.ReceiverStep.separate",
    "Runtime.External.ReceiverStep.stale_approval",
    "Runtime.External.ReceiverStep.consumed",
    "Runtime.External.Router.private_publication",
    "Runtime.External.PublicationGate.issued",
    "Runtime.External.PublicationGate.stale_domain",
    "Runtime.External.Receiver.provenance",
    "Runtime.External.Receiver.no_reissue",
    "Runtime.External.Receiver.no_operator",
    "Runtime.External.Admission.only_declared",
    "Runtime.External.Admission.local_checks",
    "Runtime.External.Ballot.stale_view",
    "Runtime.External.Ballot.unmediated",
    "Spec.fast_iff_meaning", "Monitor.ticket_once", "Monitor.observed_effect",
    "Driver.durable_effect", "Driver.every_dispatch", "Driver.unique_dispatch",
    "Driver.restored_pending", "Policy.validated_iff", "Codec.wire_issued",
    "Boundary.wire_dispatch", "Boundary.live_issue", "Closed.live_to_full",
    "Closed.whole_prefix", "Project.workspace_iff", "ProjectProof.nine_at_dispatch",
    "Interface.read_only", "Interface.no_payload", "View.wire_verified", "View.no_authority",
    "Closed.every_record", "Trail.permitted", "Trail.events_eq",
    "Seal.verified", "Seal.no_authority", "Closed.sealed_log", "Closed.workspace_seal",
    "Trail.tickets_eq", "Trail.calls_eq",
    "Closed.session_dispatch", "Closed.certified_log", "Audit.agrees", "Audit.no_authority",
    "Closed.certified_line", "Wire.dispatch", "Wire.snapshot", "Wire.malformed",
    "Ledger.chronological", "Ledger.balance", "Closed.sealed_receipts", "Closed.workspace_history",
    "Closed.end_to_end", "Closed.workspace_all", "Policy.aligned_keys", "Keys.witness_components",
    "Runtime.boot_verified", "Runtime.no_client_approval", "Runtime.deployed",
    "Runtime.never_twice", "Runtime.frozen_closed", "Runtime.single_flight",
    "Runtime.authorized", "Runtime.finite_refines", "Runtime.real_checks",
    "Runtime.validation", "Runtime.arbitrary_prefix", "Runtime.Wire.measured_boot",
    "Runtime.Wire.issued", "Runtime.Wire.malformed",
    "Runtime.Host.device_l1", "Runtime.Host.certificate_iff", "Runtime.Host.issued_before_effect",
    "Runtime.Host.checked_media", "Runtime.Host.frozen_halts", "Runtime.Host.ambiguous_crash",
    "Runtime.Host.no_rollback", "Runtime.Host.recovered_budget", "Runtime.Host.unique_effects",
    "Runtime.Host.reconnect_needs_read", "Runtime.Host.stale_after_recovery",
    "Runtime.Program.prefix_safe", "Runtime.Program.commit_exact", "Runtime.Closed.production",
    "Runtime.Installation.exact_installation", "Runtime.Installation.changed_artifact",
    "Runtime.Wire.test_confirmed", "Runtime.Wire.single_reply",
    "Runtime.Wire.serialized_dispatch", "Runtime.Wire.serialized_receipt",
    "Runtime.Text.scanRev_eq", "Runtime.Text.consumed", "Runtime.Text.distinct_fields", "Runtime.Text.unsigned",
    "Runtime.Program.rust_injective", "Runtime.Installation.canonical_measurements",
    "Runtime.Program.realizable", "Runtime.Resources.complete_installation",
    "Runtime.Resources.write_explained", "Runtime.Resources.immutable",
    "Runtime.Names.no_path_alias", "Runtime.Names.components", "Runtime.Names.aliases_blocked",
    "Runtime.Resources.reserved_immutable", "Runtime.Resources.single_identity",
    "Runtime.Supervisor.refines", "Runtime.Supervisor.failed_receipt", "Runtime.Supervisor.real_receipt",
    "Runtime.Supervisor.force_bound", "Runtime.Supervisor.no_guest_force", "Runtime.Supervisor.frozen",
    "Runtime.Supervisor.explained", "Runtime.Supervisor.all_signals",
    "Runtime.Topology.deployment", "Runtime.Topology.arbitrary_clients",
    "Runtime.Topology.certificate", "Runtime.Topology.snapshots_are_insufficient",
    "Runtime.Client.parse_distinct_fields", "Runtime.Client.binding",
    "Runtime.Client.reject_replay_id", "Runtime.Client.reject_over_limit",
    "Runtime.Client.reject_nonlocal", "Runtime.Client.issued",
    "Runtime.Client.stale_handle_inert", "Runtime.Client.concurrent_connect_rejected",
    "Runtime.Client.timeout_closes_or_freezes", "Runtime.Client.timeout_pending_freezes",
    "Runtime.Client.refines_supervisor", "Runtime.Client.all_client_sessions",
    "Runtime.Client.handoff_needs_read", "Runtime.Client.exhausted_no_offer",
    "Runtime.Client.request_progress", "Runtime.Client.denial_preserves_id",
    "Runtime.Client.last_attempt_can_finish",
    "Runtime.Workspace.every_cut", "Runtime.Workspace.each_effect",
    "Runtime.Workspace.rename_result", "Runtime.Workspace.batch_change_explained",
    "Runtime.Workspace.final_bytes", "Runtime.Workspace.single_visibility",
    "Runtime.Workspace.batch_no_replay", "Runtime.ProjectRun.complete",
    "Runtime.ProjectRun.stale_after_edit", "Runtime.ProjectRun.limited_output",
    "Runtime.ProjectRun.requires_test", "Runtime.Mount.serialized",
    "Runtime.Mount.client_authority", "Runtime.Mount.test_or_stop", "Runtime.Managed.decision",
    "Runtime.Attestation.approved", "Runtime.Attestation.uncovered_transfer",
    "Runtime.Attestation.mounted", "Runtime.Pointer.full_replay", "Runtime.Pointer.short_prefix",
    "Runtime.Pointer.only_old_or_complete", "Runtime.Pointer.stale_parent",
    "Runtime.Publication.exact_candidate", "Runtime.Publication.spent_once",
    "Runtime.Publication.stale_approval", "Runtime.Publication.substitution",
    "Runtime.Publication.compare_and_swap", "Runtime.Publication.recovery_read_only",
    "Runtime.Mount.before_test", "Runtime.Mount.test_was_permitted",
    "Runtime.Chain.end_to_end", "Runtime.Chain.provenance", "Runtime.Chain.stop_reuses_pass",
    "Runtime.Chain.publication_provenance", "Runtime.Chain.cut", "Runtime.Chain.reconnect",
    "Runtime.Managed.test_permit", "Runtime.Managed.recovered_only", "Runtime.Managed.history_checked",
    "Runtime.Managed.mounted", "Runtime.Managed.confirmed", "Runtime.Managed.published",
    "Runtime.Managed.reply", "Runtime.Managed.refusal", "Runtime.Delivery.bound",
    "Runtime.Delivery.file_only", "Runtime.Delivery.tests_only", "Runtime.Delivery.no_extra_data",
    "Runtime.Delivery.denial_empty", "Runtime.Delivery.unique", "Runtime.Delivery.lengths",
    "Runtime.Delivery.every_reply",
    "Runtime.Lineage.no_read_in_batch", "Runtime.Lineage.read_packet",
    "Runtime.Lineage.read_origin", "Runtime.Lineage.public_read",
    "Runtime.Lineage.earlier_read", "Runtime.Lineage.explained", "Runtime.Lineage.no_bypass",
    "Runtime.Serial.prefix_versions", "Runtime.Serial.prefix_ports", "Runtime.Serial.retired",
    "Runtime.Serial.later_version", "Runtime.Serial.unique_change", "Runtime.Serial.same_change",
    "Runtime.Serial.time_once", "Runtime.Serial.one_use", "Runtime.Serial.authorized",
    "Runtime.Witness.boots", "Runtime.Witness.completes", "Runtime.Witness.issued_bytes",
    "Runtime.Witness.rejects_early", "Runtime.Witness.recovery_impossible",
    "Runtime.Witness.client_envelope_witness",
    "Runtime.Owner.Machine.primitive_refines", "Runtime.Owner.Machine.one_successor",
    "Runtime.Owner.Machine.stage_private", "Runtime.Owner.Machine.freeze_wrong",
    "Runtime.Owner.Machine.after_selection", "Runtime.Owner.Machine.once",
    "Runtime.Owner.Machine.post_crash", "Runtime.Owner.Machine.simulates",
    "Runtime.Owner.Machine.refinement", "Runtime.Owner.Machine.no_bypass",
    "Runtime.Owner.Machine.fixed_inventory", "Runtime.Owner.Machine.registered",
    "Runtime.Owner.Machine.protected_forever", "Runtime.Owner.Machine.must_drain",
    "Runtime.Owner.Machine.read_before_change", "Runtime.Owner.Machine.total_coverage",
    "Runtime.Owner.Machine.durable_prefix", "Runtime.Owner.Machine.durable_choice",
    "Runtime.Owner.Machine.one_installation", "Runtime.Owner.Machine.slot_origin",
    "Runtime.Owner.Machine.release_origin", "Runtime.Owner.Machine.release_once",
    "Runtime.Owner.Machine.local_selection", "Runtime.Owner.Machine.run_selection",
    "Runtime.Owner.Machine.attested",
    "Runtime.Owner.Program.byte_identity", "Runtime.Owner.Program.ordered",
    "Runtime.Owner.Tools.exact_tag", "Runtime.Owner.Tools.sealed", "Runtime.Owner.Tools.complete",
    "Runtime.Owner.Tools.no_extra", "Runtime.Owner.Tools.unfinished",
    "Runtime.Owner.Machine.genesis_scope", "Runtime.Owner.Machine.selected_test",
    "Runtime.Owner.Wire.exact_challenge", "Runtime.Owner.Trial.fixed_cases", "Runtime.Owner.Trial.no_substitution",
    "Runtime.Owner.Settlement.only_once", "Runtime.Owner.Settlement.issue",
    "Runtime.Owner.Settlement.read_only", "Runtime.Owner.Settlement.confirmed",
    "Runtime.Owner.Settlement.lost", "Runtime.Owner.Settlement.stable",
    "Runtime.Owner.Handles.no_extra_files", "Runtime.Owner.Handles.observed",
    "Runtime.Owner.Handles.owner_only_stdio", "Runtime.Owner.Handles.relay_exact",
    "Runtime.Owner.Handles.refuse_hidden", "Runtime.Text.escaped_eq",
    "Runtime.Owner.no_raw", "Runtime.Owner.closed", "Runtime.Owner.no_retry",
    "Runtime.Owner.rejected_packet", "Runtime.Owner.Slot.every_visible", "Runtime.Owner.Slot.once",
    "Runtime.Owner.Slot.earlier_ingress", "Runtime.Owner.Slot.simulates", "Runtime.Owner.Slot.preserves",
    "Runtime.Owner.Code.roundtrip", "Runtime.Owner.Code.no_alias", "Runtime.Owner.Code.unique_bytes",
    "Runtime.Owner.Witness.no_inheritance", "Runtime.Owner.Witness.changed_once",
    "Runtime.Owner.Witness.fork_is_not_serial", "Runtime.Owner.Witness.torn_or_relabelled",
    "Runtime.Owner.Public.no_file_bodies", "Runtime.Owner.Public.numbers_only",
    "Runtime.Owner.Code.public_projection", "Runtime.Owner.Code.refusal", "Runtime.Owner.Gate.exact_step",
    "Runtime.Owner.Gate.authentic_test", "Runtime.Owner.Gate.no_relabel", "Runtime.Owner.Wire.deployed",
    "Runtime.Owner.Wire.only_selected", "Runtime.Owner.Wire.fail_closed", "Runtime.Owner.Wire.local_only",
    "Runtime.Owner.Wire.permits", "Runtime.Owner.Trial.text_decided", "Runtime.Owner.Trial.external_bound",
    "Runtime.Owner.Trial.diagnostics_bound", "Runtime.Owner.Trial.refuses_old",
}
MEDIATION = {
    "check_iff", "no_bypass_iff", "characterization", "unobserved", "no_double_effect",
    "Gateway.Isolated.for_all_agents", "Gateway.Isolated.permanent",
    "Gateway.Physical.l1", "Gateway.Physical.no_certificate",
}


def require(condition, msg):
    if not condition:
        raise RuntimeError(msg)


def declarations():
    """Only public declarations are roots. Private dependencies are checked transitively."""
    sources = sorted((ROOT / "AgentGuard/L1").rglob("*.lean"))
    imports = {}
    rows = []
    for path in [*sources, ROOT / "AgentGuard/Protocol.lean", ROOT / "ScopeChecks.lean"]:
        namespace = []
        text = path.read_text()
        if path in sources:
            require(not re.search(r"\b(sorry|sorryAx|admit|native_decide|axiom|unsafe|partial|opaque)\b", text),
                    f"Unchecked declaration in {path}")
            module = ".".join(path.relative_to(ROOT).with_suffix("").parts)
            imports[module] = set(re.findall(r"^import (\S+)", text, re.M))
        for line_num, line in enumerate(text.splitlines(), 1):
            if line.startswith("namespace "):
                namespace.append(line.split()[1])
            elif line.startswith("end "):
                require(namespace.pop() == line.split()[1], f"Unmatched namespace in {path}")
            elif m := re.match(r"^(?:@\[.*\]\s+)?(?:theorem|lemma)\s+([^\s(]+)", line):
                rows.append(dict(theorem=".".join([*namespace, m[1]]), file=str(path.relative_to(ROOT)), line=line_num))
        require(not namespace, f"Unclosed namespace in {path}")
    reachable, todo = set(), [MODULE]
    while todo:
        module = todo.pop()
        if module not in reachable:
            require(module in imports, f"Unexpected dependency {module}")
            reachable.add(module)
            todo.extend(imports[module] - {"AgentGuard.Protocol", "AgentGuard.ProtocolCodec"})
    require(set(imports) == reachable, "Unreachable L1 modules")
    main = (ROOT / "L1Main.lean").read_text()
    require(not re.search(r"\b(sorry|sorryAx|admit|native_decide|axiom|unsafe|partial|opaque)\b", main),
            "Unchecked declaration in the measured service")
    require("import AgentGuard.L1.Wire" in (ROOT / "Main.lean").read_text() and
            all(line in main for line in ["import AgentGuard.L1.Runtime.Wire",
            'args == ["--l1-runtime"]', "L1.Runtime.Wire.boot", "L1.Runtime.Wire.transmit b s line",
            "L1.Runtime.Client.transmit b s", "L1.Runtime.Wire.emit b s .checked",
            'args == ["--l1-managed"]', "L1.Runtime.Managed.evaluate line",
            'args == ["--l1-owner"]', "L1.Runtime.Owner.Wire.evaluate line",
            'args == ["--l1-owner-reconcile"]', "L1.Runtime.Owner.Settlement.inspect",
            'args == ["--l1-owner-handles"]', "L1.Runtime.Owner.Handles.accept",
            'args == ["--l1-owner-inventory"]', "L1.Runtime.Owner.Wire.inventory"]),
            "The executable must use the verified request router")
    for file, target in [("ExternalMain.lean", "Router.evaluate mode raw"),
                         ("EmitExternal.lean", "Permit.assembly")]:
        entry = (ROOT / file).read_text()
        require(f"AgentGuard.L1.Runtime.External.{target}" in entry and
                not re.search(r"\b(sorry|sorryAx|admit|native_decide|axiom|unsafe|partial|opaque)\b", entry),
                "Unchecked external entry point")
    require("AgentGuard.L1.Runtime.External.SessionPort.query tag raw" in
            (ROOT / "ExternalMain.lean").read_text(), "Missing data-only validator")
    names = {row["theorem"] for row in rows}
    require(len(names) == len(rows), "Repeated theorem name")
    require({"AgentGuard.L1." + n for n in REQUIRED} <= names, "Missing a required L1 result")
    require({"Mediation." + n for n in MEDIATION} <= names, "Missing a required mediation result")
    return rows


def inventory(path, roots):
    names, theorems, axioms, kinds = {0: ""}, set(), set(), Counter()
    opaque = set()
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for line in stream:
            sha.update(line)
            if not line.startswith((b'{"in":', b'{"thm":', b'{"axiom":', b'{"def":', b'{"induct":',
                                    b'{"opaque":', b'{"quot":', b'{"rec":', b'{"ctor":')):
                continue
            row = json.loads(line)
            if "in" in row:
                node = row.get("str", row.get("num"))
                parent = names[node["pre"]]
                names[row["in"]] = (parent + "." if parent else "") + str(node.get("str", node.get("i")))
            else:
                kind = next(iter(row))
                kinds[kind] += 1
                if kind == "opaque":
                    opaque.add(names[row[kind]["name"]])
                if kind in ("thm", "axiom"):
                    target = theorems if kind == "thm" else axioms
                    target.add(names[row[kind]["name"]])
    require(not roots - theorems, f"Missing export roots {sorted(roots - theorems)}")
    require(axioms <= STANDARD, f"Unexpected exported axioms {axioms - STANDARD}")
    return dict(roots=len(roots), axioms=sorted(axioms), opaque=sorted(opaque), declarations=kinds,
                sha256=sha.hexdigest(), bytes=path.stat().st_size)


def sources():
    files = [ROOT / "lakefile.toml", ROOT / "lean-toolchain", *ROOT.glob("*.lean"),
             *(ROOT / "AgentGuard").rglob("*.lean")]
    data = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)}
    data["../proxy/src/deployment/ledger/program.rs"] = hashlib.sha256(TRANSACTION.read_bytes()).hexdigest()
    data["../proxy/src/deployment/owner/program.rs"] = hashlib.sha256(OWNER_TX.read_bytes()).hexdigest()
    data["../proxy/src/deployment/owner/tool_ops.rs"] = hashlib.sha256(TOOLS.read_bytes()).hexdigest()
    return data


def verify(out, export=False, replay=None, expected=None, expected_runtime=None):
    def run(label, *cmd, stdin=None):
        log = out / (label + ".log")
        with log.open("xb") as target:
            result = subprocess.run(["lake", *cmd], cwd=ROOT, stdin=stdin, stdout=target,
                                    stderr=subprocess.STDOUT, timeout=900)
        output = log.read_text()
        if result.returncode:
            print(output[-4000:])
            result.check_returncode()
        return output

    rows = declarations()
    names = [r["theorem"] for r in rows]
    runtime = [n for n in names if n.startswith("AgentGuard.L1.Runtime.")]
    bundles = [("proofs", "inventory", names, expected), ("runtime", "runtime", runtime, expected_runtime)]
    before = sources()
    if replay is not None:
        require(json.loads((replay / "sources.json").read_text()) == before, "Lean source mismatch")
        require(json.loads((replay / "theorems.json").read_text()) == rows, "Theorem manifest mismatch")
        require((replay / "roots.txt").read_text().splitlines() == names, "Theorem names mismatch")
        checked = []
        for label, meta, roots, pin in bundles:
            path = replay / (label + ".ndjson")
            info = inventory(path, set(roots))
            require(pin is None or info["sha256"] == pin, f"Unexpected {label} digest")
            require(info == json.loads((replay / (meta + ".json")).read_text()), "Proof inventory mismatch")
            if label == "runtime":
                check_runtime(info)
            checked.append((path, info))
        for path, info in checked:
            print(f"Replaying {path.name}, {info['roots']} roots, SHA-256 {info['sha256']}", flush=True)
            independent(run, out, path)
            require(hashlib.sha256(path.read_bytes()).hexdigest() == info["sha256"], "Proof changed during replay")
        require(before == sources(), "Lean sources changed during replay")
        return
    print(f"Building {MODULE}", flush=True)
    require("warning:" not in run("build", "build", MODULE), "Lean emitted warnings, see build.log")
    run("driver", "env", "lean", "--run", "EmitTransaction.lean")
    require((out / "driver.log").read_bytes() == TRANSACTION.read_bytes(),
            "The Rust transaction differs from the verified Lean program")
    require('include!("program.rs");' in (TRANSACTION.parent / "transaction.rs").read_text(),
            "The supervisor must compile the verified transaction")
    run("owner-driver", "env", "lean", "--run", "EmitOwner.lean")
    require((out / "owner-driver.log").read_bytes() == OWNER_TX.read_bytes(),
            "Native owner selector differs from the verified program")
    require('include!("program.rs");' in (OWNER_TX.parent / "channel.rs").read_text(),
            "The resource owner must compile the verified selector")
    run("owner-tools", "env", "lean", "--run", "EmitOwner.lean", "--tools")
    require((out / "owner-tools.log").read_bytes() == TOOLS.read_bytes() and
            'include!("tool_ops.rs");' in (TOOLS.parent / "tools.rs").read_text(),
            "Native launcher must use exactly the verified role table")
    run("external-routes", "env", "lean", "--run", "EmitExternal.lean", "--routes")
    require((out / "external-routes.log").read_bytes() ==
            b"open .row\nclose .row\nselect .row\ndrain .row\nrotate .admin\nreview .admin\n"
            b"approve .admin\nclaim .admin\napplied .admin\n", "Unexpected record name classes")
    run("external-program", "env", "lean", "--run", "EmitExternal.lean", "--program")
    require((out / "external-program.log").read_bytes() == b"ABRGCF\nPDS\nVXIQH\n",
            "The external program order differs from the verified program")
    run("scope", "env", "lean", "-o", ".lake/build/lib/lean/ScopeChecks.olean", "ScopeChecks.lean")
    roots = names
    check = out / "Audit.lean"
    check.write_text(f"import {MODULE}\nimport ScopeChecks\n" + "".join(f"#print axioms {n}\n" for n in roots))
    result = run("axioms", "env", "lean", str(check))
    found = re.findall(r"'([^']+)' (?:depends on axioms:\s*\[([^]]*)\]|does not depend on any axioms)", result)
    require([name for name, _ in found] == roots, f"Incomplete axiom output {len(found)} of {len(roots)}")
    for name, ax in found:
        require({a.strip() for a in ax.split(",")} - {""} <= STANDARD, f"Unexpected axioms for {name}: {ax}")
    (out / "theorems.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n")
    (out / "roots.txt").write_text("\n".join(names) + "\n")
    print(f"{len(roots)} theorem roots checked, no nonstandard axioms", flush=True)
    run("fresh", "env", "leanchecker", "--fresh", "-v", MODULE)
    print("Lean fresh replay passed", flush=True)
    if not export:
        return
    for label, meta, roots, _ in bundles:
        path = out / (label + ".ndjson")
        mode = [] if label == "runtime" else ["ScopeChecks"]
        with path.open("xb") as dst, (out / (label + "-export.log")).open("xb") as err:
            subprocess.run(["lake", "env", "leanexport", MODULE, *mode, "--", *roots],
                           cwd=ROOT, stdout=dst, stderr=err, check=True, timeout=600)
        info = inventory(path, set(roots))
        if label == "runtime":
            check_runtime(info)
        (out / (meta + ".json")).write_text(json.dumps(info, indent=2) + "\n")
        print(f"Exported {path.name}, {len(roots)} roots, SHA-256 {info['sha256']}", flush=True)
        independent(run, out, path)
        require(hashlib.sha256(path.read_bytes()).hexdigest() == info["sha256"], "Proof changed during checks")
    require(before == sources(), "Lean sources changed during verification")
    (out / "sources.json").write_text(json.dumps(before, indent=2) + "\n")


def check_runtime(info):
    extra = set(info["opaque"]) - RUNTIME_OPAQUE
    require(not extra, f"Unreviewed opaque definitions in runtime: {sorted(extra)}")


def independent(run, out, path):
    # Generate the checker configuration locally. Never execute instructions
    # or consult an axiom allowlist shipped by the bundle being checked.
    runtime = path.name == "runtime.ndjson"
    prefix = "runtime-" if runtime else ""
    config = out / (prefix + "nanoda.json")
    config.write_text(json.dumps(dict(use_stdin=True, num_threads=4, stack_size_bytes=134217728,
        permitted_axioms=sorted(STANDARD), unpermitted_axiom_hard_error=True,
        nat_extension=True, string_extension=True, print_success_message=True, pp_to_stdout=True,
        pp_declars=["AgentGuard.L1.Runtime.Supervisor.all_signals",
                    "AgentGuard.L1.Runtime.Client.all_client_sessions",
                    "AgentGuard.L1.Runtime.Client.issued",
                    "AgentGuard.L1.Runtime.Topology.deployment",
                    "AgentGuard.L1.Runtime.Workspace.batch_change_explained",
                    "AgentGuard.L1.Runtime.Mount.client_authority",
                    "AgentGuard.L1.Runtime.Managed.decision",
                    "AgentGuard.L1.Runtime.Chain.end_to_end",
                    "AgentGuard.L1.Runtime.Chain.publication_provenance",
                    "AgentGuard.L1.Runtime.Attestation.mounted",
                    "AgentGuard.L1.Runtime.Pointer.full_replay",
                    "AgentGuard.L1.Runtime.Publication.exact_candidate",
                    "AgentGuard.L1.Runtime.Witness.completes",
                    "AgentGuard.L1.Runtime.Witness.recovery_impossible"] if runtime else [
                    "AgentGuard.L1.Runtime.Supervisor.all_signals",
                    "AgentGuard.L1.Runtime.Supervisor.force_bound",
                    "AgentGuard.L1.Runtime.Supervisor.real_receipt",
                    "AgentGuard.L1.Runtime.Wire.serialized_dispatch",
                    "AgentGuard.L1.Runtime.Wire.serialized_receipt",
                    "AgentGuard.L1.Runtime.Resources.complete_installation",
                    "AgentGuard.L1.Runtime.Resources.write_explained",
                    "AgentGuard.L1.Runtime.Closed.production", "AgentGuard.L1.Runtime.Host.device_l1",
                    "AgentGuard.L1.Runtime.Host.certificate_iff", "AgentGuard.L1.Runtime.Host.unique_effects",
                    "Mediation.Gateway.Physical.l1", "AgentGuard.L1.Runtime.Wire.issued",
                    "AgentGuard.L1.Runtime.validation", "AgentGuard.L1.Runtime.never_twice",
                    "AgentGuard.L1.Closed.workspace_seal", "AgentGuard.L1.Closed.every_record",
                    "AgentGuard.L1.Closed.session_dispatch", "AgentGuard.L1.Closed.certified_log",
                    "AgentGuard.L1.Closed.certified_line", "AgentGuard.L1.Wire.dispatch",
                    "AgentGuard.L1.Closed.live_to_full", "AgentGuard.L1.Closed.whole_prefix",
                    "AgentGuard.L1.Boundary.live_issue", "AgentGuard.L1.Policy.workspace_dispatch"])))
    with path.open("rb") as src:
        report = run(prefix + "nanoda", "env", "nanoda_bin", str(config), stdin=src)
        require(re.search(r"Checked [1-9][0-9]* declarations with no errors", report),
                "nanoda did not report success")
    require("Lean default kernel accepts the solution" in run(prefix + "leanchecker", "env", "leanchecker", "--from-export", str(path)),
            "leanchecker did not report success")
    # The concrete external transaction reduces two complete JSON histories.
    # Increase the deterministic reduction budget, keeping every declaration.
    reduction = ["--config:lazyDelta=300000", "--config:whnf=300000",
                 "--config:whnfEager=300000", "--config:recDepth=150000"]
    require(re.search(r"checked [1-9][0-9]* declarations",
                      run(prefix + "lean4lean", "env", "lean4lean", *reduction, "--import", str(path))),
            "lean4lean did not report success")
    print("nanoda, leanchecker and lean4lean accepted the exported declarations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--export", type=Path, help="write and recheck a proof bundle in a new directory")
    mode.add_argument("--replay", type=Path, help="independently recheck an exported directory read-only")
    parser.add_argument("--expect-sha256", help="trusted digest of proofs.ndjson for --replay")
    parser.add_argument("--expect-runtime-sha256", help="trusted digest of runtime.ndjson for --replay")
    args = parser.parse_args()
    if (args.expect_sha256 is not None or args.expect_runtime_sha256 is not None) and not args.replay:
        parser.error("proof digests require --replay")
    if args.export:
        args.export.mkdir(parents=True, exist_ok=False)
        verify(args.export.resolve(), True)
    else:
        with tempfile.TemporaryDirectory(prefix="ag-l1-") as tmp:
            verify(Path(tmp), replay=args.replay.resolve() if args.replay else None,
                   expected=args.expect_sha256, expected_runtime=args.expect_runtime_sha256)
