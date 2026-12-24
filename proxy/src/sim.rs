use crate::agents_md::CompiledAgentsPolicy;
use crate::canonicalizer::{canonicalize_mcp_tool_call_full, canonicalize_path};
use crate::kernel_client::KernelClient;
use crate::protocol::{self, ProtocolSpec};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::Instant;

/// Runs a JSON trace scenario file directly against a fresh warm Lean 4 Universal Protocol
/// kernel compiled from ```` ```agent-protocol ````!
///
/// Supported step objects in the JSON array:
/// - Tool step: `{"label": "...", "tool": "navigate_page", "args": {"pageId": 7}, "out": {"pageId": 7}, "ok": true, "ts": 1000, "expect": "allow"|"deny", "expectRule": "browser/own-page"}`
/// - Host signal step: `{"signal": "test_pass", "args": {}, "ts": 1000}` (or `{"host": "test_pass", ...}`)
/// - Stop-Gate step: `{"stop_gate": true, "expect": "deny"|"allow", "expectRule": "browser/close-own-pages"}`
pub fn run_protocol_simulate(
    trace_path: &Path,
    workspace: &Path,
    kernel_bin: &Path,
    spec: &ProtocolSpec,
) -> Result<(), String> {
    let raw = std::fs::read_to_string(trace_path)
        .map_err(|e| format!("failed reading trace file '{}': {e}", trace_path.display()))?;
    let steps: Vec<Value> = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON array in '{}': {e}", trace_path.display()))?;

    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let init = kernel.protocol_init_fast(&spec.presets, &spec.raw_rules)?;
    let rules = init["rules"]
        .as_array()
        .cloned()
        .ok_or("Lean protocolInitFast missing expanded rules")?;
    let mut fast_state = init["fastState"].clone();

    println!("=== agents.lean Universal Protocol Simulator (```agent-protocol```) ===");
    println!("Policy : {} ({} expanded rule(s))", spec.source.display(), rules.len());
    println!("Trace  : {} ({} steps)\n", trace_path.display(), steps.len());

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut sim_ts: u64 = 1_700_000_000;

    for (idx, step) in steps.iter().enumerate() {
        let step_no = idx + 1;
        let ts = step.get("ts").and_then(|v| v.as_u64()).unwrap_or_else(|| {
            sim_ts += 1;
            sim_ts
        });

        // 1. Host signal step
        if let Some(sig) = step
            .get("signal")
            .or_else(|| step.get("host"))
            .and_then(|v| v.as_str())
        {
            let tool_name = if sig.starts_with("$host:") {
                sig.to_string()
            } else {
                format!("$host:{sig}")
            };
            let args = step.get("args").cloned().unwrap_or_else(|| json!({}));
            let mut flat_args = serde_json::Map::new();
            crate::adapters::flatten_scalars(&args, "", 0, &mut flat_args);
            let event = json!({
                "call": {"tool": tool_name, "args": Value::Object(flat_args), "ts": ts},
                "ok": true,
                "out": {},
                "ts": ts,
            });
            let cresp = kernel.protocol_commit_fast(&rules, &fast_state, &event)?;
            fast_state = cresp["fastState"].clone();
            println!("[HOST ] #{step_no} signal({tool_name}) committed");
            passed += 1;
            continue;
        }

        // 2. Stop-Gate (`$lifecycle:stop`) or regular Tool call step
        let is_stop = step.get("stop_gate").and_then(|v| v.as_bool()).unwrap_or(false);
        let (label, call) = if is_stop {
            let lbl = step
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or("$lifecycle:stop (Stop-Gate)");
            (
                lbl.to_string(),
                json!({"tool": "$lifecycle:stop", "args": {}, "ts": ts}),
            )
        } else {
            let tool = step
                .get("tool")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("step #{step_no}: missing 'tool', 'signal', or 'stop_gate'"))?;
            let args = step.get("args").cloned().unwrap_or_else(|| json!({}));
            let mut c = protocol::build_canonical_call_for_spec(spec, tool, &args, workspace);
            c["ts"] = json!(ts);
            let lbl = step
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or(tool)
                .to_string();
            (lbl, c)
        };

        let t0 = Instant::now();
        let eval = kernel.protocol_eval_fast(&rules, &fast_state, &[], &call)?;
        let us = t0.elapsed().as_micros();

        let allow = eval["allow"].as_bool().unwrap_or(false);
        let decision = if allow { "allow" } else { "deny" };
        let viol_ids: Vec<String> = eval["violations"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| {
                        v["id"]
                            .as_str()
                            .or_else(|| v["ruleId"].as_str())
                            .map(String::from)
                    })
                    .collect()
            })
            .unwrap_or_default();

        let expect = step.get("expect").and_then(|v| v.as_str());
        let expect_rule = step.get("expectRule").and_then(|v| v.as_str());
        let dec_ok = expect.map(|e| e == decision).unwrap_or(true);
        let rule_ok = expect_rule
            .map(|er| viol_ids.iter().any(|v| v == er))
            .unwrap_or(true);

        if dec_ok && rule_ok {
            passed += 1;
            println!(
                "[{:>5}] #{step_no} {label} ({us} us){}",
                decision.to_uppercase(),
                if viol_ids.is_empty() {
                    String::new()
                } else {
                    format!(" -> violates [{}]", viol_ids.join(", "))
                }
            );
        } else {
            failed += 1;
            println!(
                "[FAIL ] #{step_no} {label}: expected decision={expect:?} rule={expect_rule:?}, got decision='{decision}' violations={viol_ids:?}"
            );
        }

        // If allowed and not a read-only stop_gate, commit the simulated outcome to Lean FastState!
        if allow && !is_stop {
            let ok = step.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
            let out = step.get("out").cloned().unwrap_or_else(|| json!({}));
            let event = json!({
                "call": call,
                "ok": ok,
                "out": out,
                "ts": ts,
            });
            let cresp = kernel.protocol_commit_fast(&rules, &fast_state, &event)?;
            fast_state = cresp["fastState"].clone();
        }
    }

    println!("\nProtocol simulation summary: {passed} passed, {failed} failed.");
    if failed > 0 {
        return Err(format!("protocol simulation failed ({failed} assertion mismatch(es))"));
    }
    Ok(())
}

/// Runs a JSON trace scenario file against a fresh warm Lean 4 kernel compiled from `AGENTS.md`.
///
/// Scenario JSON format: array of step objects, each either:
/// - Tool step: `{"label": "...", "tool": "Edit", "args": {"file_path": "README.md"}, "expect": "deny", "expectTheorem": "..."}`
/// - Host event: `{"host": "setPhase", "phase": "implement"}` (also: `lockScope`, `unlockScope`,
///   `grantApproval`, `recordTestPass`, `declassify`, `resetWriteStreak`, `extendBlastRadius`, `recordMilestone`)
pub fn run_simulate(
    trace_path: &Path,
    workspace: &Path,
    kernel_bin: &Path,
    compiled: &CompiledAgentsPolicy,
    plugins: &[String],
) -> Result<(), String> {
    let raw = std::fs::read_to_string(trace_path)
        .map_err(|e| format!("failed reading trace file '{}': {e}", trace_path.display()))?;
    let steps: Vec<Value> = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON array in '{}': {e}", trace_path.display()))?;

    let mut kernel = KernelClient::spawn(kernel_bin, &compiled.policy, plugins)?;

    println!("=== Agents.lean Policy Simulator ===");
    println!("Policy : {}", compiled.source_file);
    println!("Trace  : {} ({} steps)\n", trace_path.display(), steps.len());

    let mut passed = 0usize;
    let mut failed = 0usize;

    for (idx, step) in steps.iter().enumerate() {
        let step_no = idx + 1;
        if let Some(host_kind) = step.get("host").and_then(|v| v.as_str()) {
            let res = apply_sim_host_event(&mut kernel, host_kind, step, workspace)?;
            if res.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                println!("[FAIL ] #{step_no} HostEvent({host_kind}) rejected: {res}");
                failed += 1;
            } else {
                println!("[HOST ] #{step_no} HostEvent({host_kind}) applied");
                passed += 1;
            }
            continue;
        }

        let tool = step
            .get("tool")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("step #{step_no}: missing 'tool' or 'host'"))?;
        let args = step.get("args").cloned().unwrap_or_else(|| json!({}));
        let label = step
            .get("label")
            .and_then(|v| v.as_str())
            .unwrap_or(tool);

        let t0 = Instant::now();
        let act = canonicalize_mcp_tool_call_full(
            tool,
            &args,
            workspace,
            &compiled.safe_commands,
            &compiled.tool_capabilities,
        );
        let eval = kernel.evaluate(&act)?;
        let us = t0.elapsed().as_micros();

        let expect = step.get("expect").and_then(|v| v.as_str());
        let expect_thm = step.get("expectTheorem").and_then(|v| v.as_str());
        let actual_thm = eval.violation.as_ref().map(|v| v.theorem.as_str());

        let dec_ok = expect.map(|e| e == eval.decision).unwrap_or(true);
        let thm_ok = expect_thm.map(|t| Some(t) == actual_thm).unwrap_or(true);

        if dec_ok && thm_ok {
            passed += 1;
            println!(
                "[{:>5}] #{step_no} {label} ({us} us){}",
                eval.decision.to_uppercase(),
                actual_thm
                    .map(|t| format!(" -> {t}"))
                    .unwrap_or_default()
            );
        } else {
            failed += 1;
            println!(
                "[FAIL ] #{step_no} {label}: expected decision={expect:?} theorem={expect_thm:?}, got decision='{}' theorem={actual_thm:?}",
                eval.decision
            );
        }
    }

    println!("\nSimulation summary: {passed} passed, {failed} failed.");
    if failed > 0 {
        return Err(format!("simulation failed ({failed} assertion mismatch(es))"));
    }
    Ok(())
}

fn apply_sim_host_event(
    kernel: &mut KernelClient,
    kind: &str,
    step: &Value,
    workspace: &Path,
) -> Result<Value, String> {
    match kind {
        "setPhase" => {
            let ph = step
                .get("phase")
                .and_then(|v| v.as_str())
                .ok_or("setPhase missing 'phase'")?;
            kernel.set_phase(ph)
        }
        "lockScope" => {
            let arr = step
                .get("paths")
                .and_then(|v| v.as_array())
                .ok_or("lockScope missing 'paths' array")?;
            let mut scopes = Vec::new();
            for p in arr {
                let raw = p.as_str().ok_or("lockScope paths must be strings")?;
                scopes.push(canonicalize_path(Path::new(raw), workspace)?);
            }
            kernel.lock_scope(&scopes)
        }
        "unlockScope" => kernel.unlock_scope(),
        "grantApproval" => {
            let tag = step
                .get("tag")
                .and_then(|v| v.as_str())
                .ok_or("grantApproval missing 'tag'")?;
            kernel.grant_approval(tag)
        }
        "recordTestPass" => kernel.record_test_pass(),
        "declassify" => kernel.declassify(),
        "resetWriteStreak" => kernel.reset_write_streak(),
        "extendBlastRadius" => {
            let extra = step
                .get("extra")
                .and_then(|v| v.as_u64())
                .ok_or("extendBlastRadius missing integer 'extra'")?;
            kernel.extend_blast_radius(extra)
        }
        "recordMilestone" => {
            let name = step
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("recordMilestone missing 'name'")?;
            kernel.record_milestone(name)
        }
        other => Err(format!("unknown simulation host event '{other}'")),
    }
}

/// Interactive terminal REPL for arbitrary-domain ```` ```agent-protocol ```` rules
/// (Coding / Browser / WorkAgent), running directly against a warm Lean 4 kernel.
pub fn run_protocol_repl(
    workspace: &Path,
    kernel_bin: &Path,
    spec: &ProtocolSpec,
) -> Result<(), String> {
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let init = kernel.protocol_init_fast(&spec.presets, &spec.raw_rules)?;
    let rules = init["rules"]
        .as_array()
        .cloned()
        .ok_or("Lean protocolInitFast missing expanded rules")?;
    let mut fast_state = init["fastState"].clone();
    let mut state_summary: Vec<String> = init["stateSummary"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let mut sim_ts: u64 = 1_700_000_000;

    println!("=== agents.lean Protocol Sandbox (REPL) ===");
    println!(
        "Policy : {} ({} expanded rule(s), mode={})",
        spec.source.display(),
        rules.len(),
        if spec.observe_mode { "observe" } else { "enforce" }
    );
    println!("Type 'help' for commands, 'quit' to exit.\n");

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut line = String::new();

    let eval_and_commit = |kernel: &mut KernelClient,
                           rules: &[Value],
                           fast_state: &mut Value,
                           state_summary: &mut Vec<String>,
                           sim_ts: &mut u64,
                           tool_name: &str,
                           args: &Value,
                           out: &Value,
                           is_stop: bool|
     -> Result<(), String> {
        *sim_ts += 1;
        let call = if is_stop {
            json!({"tool": "$lifecycle:stop", "args": {}, "ts": *sim_ts})
        } else {
            let mut c = protocol::build_canonical_call_for_spec(spec, tool_name, args, workspace);
            c["ts"] = json!(*sim_ts);
            c
        };
        let t0 = Instant::now();
        let eval = kernel.protocol_eval_fast(rules, fast_state, &[], &call)?;
        let us = t0.elapsed().as_micros();
        let allow = eval["allow"].as_bool().unwrap_or(false);
        println!("[{}] ({us} us) tool={}", if allow { "ALLOW" } else { "DENY" }, call["tool"].as_str().unwrap_or(tool_name));
        if let Some(vs) = eval["violations"].as_array() {
            for v in vs {
                let id = v["id"].as_str().or_else(|| v["ruleId"].as_str()).unwrap_or("?");
                let msg = v["message"].as_str().or_else(|| v["hint"].as_str()).unwrap_or("");
                println!("  violates {id}: {msg}");
            }
        }
        if allow && !is_stop {
            let event = json!({
                "call": call,
                "ok": true,
                "out": out,
                "ts": *sim_ts,
            });
            let cresp = kernel.protocol_commit_fast(rules, fast_state, &event)?;
            *fast_state = cresp["fastState"].clone();
            if let Some(arr) = cresp["stateSummary"].as_array() {
                *state_summary = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
            }
        }
        Ok(())
    };

    loop {
        print!("proto> ");
        let _ = stdout.flush();
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("repl read error: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let verb = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();

        match verb {
            "quit" | "exit" | "q" => break,
            "help" | "?" => {
                println!(
                    "Commands:\n\
                     \x20 call <tool> [args_json] [=> out_json]  Evaluate & commit any tool call\n\
                     \x20 read <path>                            Shorthand for Read\n\
                     \x20 edit <path>                            Shorthand for Edit\n\
                     \x20 write <path>                           Shorthand for Write\n\
                     \x20 delete <path>                          Shorthand for Delete\n\
                     \x20 signal <name> [args_json]              Commit trusted $host:<name> signal\n\
                     \x20 stop                                   Check $lifecycle:stop Stop-Gate\n\
                     \x20 status                                 Show live Lean 4 state summary\n\
                     \x20 reset                                  Reset session to initial state\n\
                     \x20 quit"
                );
            }
            "status" => {
                println!("Rules : {}", rules.len());
                for s in &state_summary {
                    println!("  - {s}");
                }
            }
            "reset" => {
                let reinit = kernel.protocol_init_fast(&spec.presets, &spec.raw_rules)?;
                fast_state = reinit["fastState"].clone();
                state_summary = reinit["stateSummary"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                println!("[OK] Protocol session reset.");
            }
            "stop" => {
                if let Err(e) = eval_and_commit(
                    &mut kernel,
                    &rules,
                    &mut fast_state,
                    &mut state_summary,
                    &mut sim_ts,
                    "$lifecycle:stop",
                    &json!({}),
                    &json!({}),
                    true,
                ) {
                    println!("[ERR] {e}");
                }
            }
            "signal" => {
                let mut sit = rest.splitn(2, char::is_whitespace);
                let sig = sit.next().unwrap_or("").trim();
                if sig.is_empty() {
                    println!("[INFO] Usage: signal <name> [args_json]");
                    continue;
                }
                let args: Value = match sit.next().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw_j) => match serde_json::from_str(raw_j) {
                        Ok(v) => v,
                        Err(e) => {
                            println!("[ERR] invalid JSON args: {e}");
                            continue;
                        }
                    },
                    None => json!({}),
                };
                let mut flat_args = serde_json::Map::new();
                crate::adapters::flatten_scalars(&args, "", 0, &mut flat_args);
                sim_ts += 1;
                let tool_name = if sig.starts_with("$host:") {
                    sig.to_string()
                } else {
                    format!("$host:{sig}")
                };
                let event = json!({
                    "call": {"tool": tool_name, "args": Value::Object(flat_args), "ts": sim_ts},
                    "ok": true,
                    "out": {},
                    "ts": sim_ts,
                });
                match kernel.protocol_commit_fast(&rules, &fast_state, &event) {
                    Ok(cresp) => {
                        fast_state = cresp["fastState"].clone();
                        if let Some(arr) = cresp["stateSummary"].as_array() {
                            state_summary = arr
                                .iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect();
                        }
                        println!("[HOST] signal({tool_name}) committed.");
                    }
                    Err(e) => println!("[ERR] {e}"),
                }
            }
            "read" | "edit" | "write" | "delete" => {
                if rest.is_empty() {
                    println!("[INFO] Usage: {verb} <path>");
                    continue;
                }
                let tool = match verb {
                    "read" => "Read",
                    "edit" => "Edit",
                    "write" => "Write",
                    "delete" => "Delete",
                    _ => unreachable!(),
                };
                if let Err(e) = eval_and_commit(
                    &mut kernel,
                    &rules,
                    &mut fast_state,
                    &mut state_summary,
                    &mut sim_ts,
                    tool,
                    &json!({"file_path": rest}),
                    &json!({}),
                    false,
                ) {
                    println!("[ERR] {e}");
                }
            }
            "call" => {
                let (call_part, out_part) = match rest.split_once("=>") {
                    Some((c, o)) => (c.trim(), Some(o.trim())),
                    None => (rest, None),
                };
                let mut cit = call_part.splitn(2, char::is_whitespace);
                let tool = cit.next().unwrap_or("").trim();
                if tool.is_empty() {
                    println!("[INFO] Usage: call <tool> [args_json] [=> out_json]");
                    continue;
                }
                let args: Value = match cit.next().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw_j) => match serde_json::from_str(raw_j) {
                        Ok(v) => v,
                        Err(e) => {
                            println!("[ERR] invalid args JSON: {e}");
                            continue;
                        }
                    },
                    None => json!({}),
                };
                let out: Value = match out_part.filter(|s| !s.is_empty()) {
                    Some(raw_o) => match serde_json::from_str(raw_o) {
                        Ok(v) => v,
                        Err(e) => {
                            println!("[ERR] invalid out JSON: {e}");
                            continue;
                        }
                    },
                    None => json!({}),
                };
                if let Err(e) = eval_and_commit(
                    &mut kernel,
                    &rules,
                    &mut fast_state,
                    &mut state_summary,
                    &mut sim_ts,
                    tool,
                    &args,
                    &out,
                    false,
                ) {
                    println!("[ERR] {e}");
                }
            }
            other => println!("Unknown command '{other}'. Type 'help'."),
        }
    }
    Ok(())
}

/// Interactive terminal REPL to test `AGENTS.md` rules against simulated tool calls in real time.
pub fn run_repl(
    workspace: &Path,
    kernel_bin: &Path,
    compiled: &CompiledAgentsPolicy,
    plugins: &[String],
) -> Result<(), String> {
    let mut kernel = KernelClient::spawn(kernel_bin, &compiled.policy, plugins)?;
    println!("=== Agents.lean Interactive Policy Sandbox (REPL) ===");
    println!("Policy   : {}", compiled.source_file);
    println!("Type 'help' for commands, 'quit' to exit.\n");

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut line = String::new();

    loop {
        print!("guard> ");
        let _ = stdout.flush();
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("repl read error: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let verb = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();

        match verb {
            "quit" | "exit" | "q" => break,
            "help" | "?" => {
                println!(
                    "Commands:\n\
                     \x20 read <path>            Simulate Read\n\
                     \x20 edit <path>            Simulate Write/Edit (auto-detects FsCreate vs FsWrite)\n\
                     \x20 delete <path>          Simulate fs_delete\n\
                     \x20 bash <cmd>             Simulate Bash Safe-Exec\n\
                     \x20 http <url> [METHOD]    Simulate http_fetch\n\
                     \x20 sql <query>            Simulate sql_query\n\
                     \x20 mcp <tool_name>        Simulate third-party MCP tool\n\
                     \x20 phase <p>              HostEvent.setPhase\n\
                     \x20 lock <path...>         HostEvent.lockScope\n\
                     \x20 unlock                 HostEvent.unlockScope\n\
                     \x20 approve <tag>          HostEvent.grantApproval\n\
                     \x20 testpass               HostEvent.recordTestPass\n\
                     \x20 milestone <name>       HostEvent.recordMilestone\n\
                     \x20 declassify             HostEvent.declassify\n\
                     \x20 continue-loop          HostEvent.resetWriteStreak\n\
                     \x20 extend <N>             HostEvent.extendBlastRadius\n\
                     \x20 status | reset | quit"
                );
            }
            "status" => println!(
                "{}",
                serde_json::to_string_pretty(&kernel.status()?).map_err(|e| e.to_string())?
            ),
            "reset" => println!("{}", kernel.reset()?),
            "phase" => println!("{}", kernel.set_phase(rest)?),
            "lock" => {
                let mut sc = Vec::new();
                for p in rest.split_whitespace() {
                    sc.push(canonicalize_path(Path::new(p), workspace)?);
                }
                println!("{}", kernel.lock_scope(&sc)?);
            }
            "unlock" => println!("{}", kernel.unlock_scope()?),
            "approve" => println!("{}", kernel.grant_approval(rest)?),
            "testpass" => println!("{}", kernel.record_test_pass()?),
            "milestone" => println!("{}", kernel.record_milestone(rest)?),
            "declassify" => println!("{}", kernel.declassify()?),
            "continue-loop" => println!("{}", kernel.reset_write_streak()?),
            "extend" => {
                let n: u64 = rest.parse().unwrap_or(1);
                println!("{}", kernel.extend_blast_radius(n)?);
            }
            "read" | "edit" | "delete" | "bash" | "http" | "sql" | "mcp" => {
                let (tool_name, args) = match verb {
                    "read" => ("Read", json!({"file_path": rest})),
                    "edit" => ("Edit", json!({"file_path": rest})),
                    "delete" => ("fs_delete", json!({"path": rest})),
                    "bash" => ("Bash", json!({"command": rest})),
                    "http" => {
                        let mut it = rest.split_whitespace();
                        let url = it.next().unwrap_or("");
                        let method = it.next().unwrap_or("GET");
                        ("http_fetch", json!({"url": url, "method": method}))
                    }
                    "sql" => ("sql_query", json!({"sql": rest})),
                    "mcp" => (rest, json!({})),
                    _ => unreachable!(),
                };
                let t0 = Instant::now();
                let act = canonicalize_mcp_tool_call_full(
                    tool_name,
                    &args,
                    workspace,
                    &compiled.safe_commands,
                    &compiled.tool_capabilities,
                );
                let eval = kernel.evaluate(&act)?;
                let us = t0.elapsed().as_micros();
                println!("[{}] ({us} us) action={act:?}", eval.decision.to_uppercase());
                if let Some(v) = eval.violation {
                    println!("  theorem : {}", v.theorem);
                    println!("  code    : {}", v.code);
                    println!("  message : {}", v.message);
                    if let Some(tag) = v.needed_approval {
                        println!("  approve : {tag}");
                    }
                    println!("  hint    : {}", v.repair_hint);
                }
            }
            other => println!("Unknown command '{other}'. Type 'help'."),
        }
    }
    Ok(())
}
