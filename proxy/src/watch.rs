use crate::daemon::DEFAULT_SESSION_ID;
use crate::protocol;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
struct PendingAction {
    session_id: String,
    tool: String,
    rules: String,
}

/// Runs the zero-daemon live interactive operator cockpit (`agents-lean watch`).
/// Tails workspace `agent-protocol` JSONL logs and pending hot-approval files with
/// single-key shortcuts (`y`, `t`, `c`, `d`, `p <phase>`, `s`, `q`).
pub fn run_watch_cockpit(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    session_filter: Option<&str>,
    once: bool,
) -> Result<(), String> {
    let proto_spec = protocol::load_spec(workspace, agents_md)?;
    let mode = if proto_spec.as_ref().map(|s| s.observe_mode).unwrap_or(false) {
        "observe"
    } else {
        "enforce"
    };
    let rule_cnt = protocol::status_summary(workspace, kernel_bin, agents_md, session_filter)
        .ok()
        .and_then(|st| st["ruleCount"].as_u64())
        .unwrap_or(0);

    println!("=== agents.lean Live Operator Cockpit ===");
    println!("Workspace : {}", workspace.display());
    println!("Engine    : agent-protocol | Mode: {mode} | Rules: {rule_cnt}");
    if let Some(sf) = session_filter {
        println!("Session   : {sf}");
    } else {
        println!("Sessions  : all workspace sessions");
    }
    if !once {
        println!("Shortcuts : [y] approve/hot-unblock | [t] test_pass | [c] reset-loop | [d] declassify | [p <phase>] | [s] status | [q] quit");
    }
    println!("----------------------------------------------------------");

    let mut seen_proto_seq: BTreeMap<String, u64> = BTreeMap::new();
    let mut seen_waiting: BTreeSet<String> = BTreeSet::new();
    let pending: Arc<Mutex<Option<PendingAction>>> = Arc::new(Mutex::new(None));

    let initial_count = scan_and_print_protocol(
        workspace,
        session_filter,
        &mut seen_proto_seq,
        &mut seen_waiting,
        &pending,
        true,
    );
    if initial_count == 0 {
        println!("[IDLE ] No protocol events recorded yet. Waiting for agent activity...");
    }

    if once {
        if let Ok(guard) = pending.lock() {
            if let Some(p) = guard.as_ref() {
                print_pending_banner(p);
            }
        }
        return Ok(());
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);
    let pending_bg = Arc::clone(&pending);
    let ws_bg = workspace.to_path_buf();
    let filter_bg = session_filter.map(str::to_string);

    let poller = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let printed = scan_and_print_protocol(
                &ws_bg,
                filter_bg.as_deref(),
                &mut seen_proto_seq,
                &mut seen_waiting,
                &pending_bg,
                false,
            );
            if printed > 0 {
                print!("watch> ");
                let _ = io::stdout().flush();
            }
            thread::sleep(Duration::from_millis(200));
        }
    });

    let stdin = io::stdin();
    let mut line = String::new();
    loop {
        print!("watch> ");
        let _ = io::stdout().flush();
        line.clear();
        let Ok(n) = stdin.lock().read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let cmd = line.trim();
        if cmd.is_empty() {
            continue;
        }
        if matches!(cmd, "q" | "quit" | "exit") {
            break;
        }
        handle_cockpit_command(
            cmd,
            workspace,
            kernel_bin,
            agents_md,
            &pending,
            session_filter,
        );
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = poller.join();
    println!("Closed agents.lean cockpit.");
    Ok(())
}

fn handle_cockpit_command(
    cmd: &str,
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    pending: &Arc<Mutex<Option<PendingAction>>>,
    session_filter: Option<&str>,
) {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return;
    }

    let current_pending = pending.lock().ok().and_then(|g| g.clone());
    let target_session = session_filter
        .map(str::to_string)
        .or_else(|| current_pending.as_ref().map(|p| p.session_id.clone()));
    let proto_sess = target_session
        .as_deref()
        .filter(|s| *s != DEFAULT_SESSION_ID);

    match parts[0] {
        "y" | "yes" | "approve" => {
            let approve_args = match parts.get(1) {
                Some(t) => json!({"tag": t}),
                None => json!({}),
            };
            match protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "approve",
                approve_args,
            ) {
                Ok(Some(out)) => {
                    println!(
                        "[OK   ] Recorded '$host:approve' (seq=#{}). Paused tool call will hot-unblock!",
                        out.seq
                    );
                    if let Ok(mut g) = pending.lock() {
                        *g = None;
                    }
                }
                Ok(None) => println!("[INFO ] No active ```agent-protocol``` in workspace."),
                Err(e) => println!("[ERR  ] approve error: {e}"),
            }
        }
        "t" | "test" | "test-pass" => {
            match protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "test_pass",
                json!({"source": "watch_cockpit"}),
            ) {
                Ok(Some(out)) => println!("[OK   ] Recorded '$host:test_pass' (seq=#{}).", out.seq),
                Ok(None) => println!("[INFO ] No active ```agent-protocol``` in workspace."),
                Err(e) => println!("[ERR  ] test_pass error: {e}"),
            }
        }
        "c" | "continue" | "reset-loop" => {
            match protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "reset_loop",
                json!({}),
            ) {
                Ok(Some(out)) => {
                    println!("[OK   ] Recorded '$host:reset_loop' (seq=#{}).", out.seq);
                    if let Ok(mut g) = pending.lock() {
                        *g = None;
                    }
                }
                Ok(None) => println!("[INFO ] No active ```agent-protocol``` in workspace."),
                Err(e) => println!("[ERR  ] reset_loop error: {e}"),
            }
        }
        "d" | "declassify" => {
            match protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "declassify",
                json!({}),
            ) {
                Ok(Some(out)) => {
                    println!("[OK   ] Recorded '$host:declassify' (seq=#{}).", out.seq);
                    if let Ok(mut g) = pending.lock() {
                        *g = None;
                    }
                }
                Ok(None) => println!("[INFO ] No active ```agent-protocol``` in workspace."),
                Err(e) => println!("[ERR  ] declassify error: {e}"),
            }
        }
        "p" | "phase" => {
            let Some(ph) = parts.get(1) else {
                println!("[INFO ] Usage: p <phase>");
                return;
            };
            match protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "phase",
                json!({"phase": ph}),
            ) {
                Ok(Some(out)) => println!("[OK   ] Recorded '$host:phase' -> '{ph}' (seq=#{}).", out.seq),
                Ok(None) => println!("[INFO ] No active ```agent-protocol``` in workspace."),
                Err(e) => println!("[ERR  ] phase error: {e}"),
            }
        }
        "s" | "status" => {
            if let Ok(pst) = protocol::status_summary(workspace, kernel_bin, agents_md, proto_sess) {
                let mode = if protocol::load_spec(workspace, agents_md)
                    .ok()
                    .flatten()
                    .map(|s| s.observe_mode)
                    .unwrap_or(false)
                {
                    "observe"
                } else {
                    "enforce"
                };
                println!(
                    "[PROTO] session={} mode={mode} seq=#{} pending={} rules={}",
                    target_session.as_deref().unwrap_or(DEFAULT_SESSION_ID),
                    pst["seq"].as_u64().unwrap_or(0),
                    pst["pendingChecks"].as_u64().unwrap_or(0),
                    pst["ruleCount"].as_u64().unwrap_or(0),
                );
                if let Some(arr) = pst["stateSummary"].as_array() {
                    for line in arr {
                        println!("        - {}", line.as_str().unwrap_or(""));
                    }
                }
            }
        }
        "h" | "?" | "help" => {
            println!("Shortcuts:");
            println!("  y [TAG]    Record $host:approve (hot-unblock paused tool call)");
            println!("  t          Record $host:test_pass");
            println!("  c          Record $host:reset_loop");
            println!("  d          Record $host:declassify");
            println!("  p <PHASE>  Record $host:phase");
            println!("  s          Show live Lean 4 protocol state");
            println!("  q          Quit cockpit");
        }
        other => println!("[INFO ] Unknown shortcut '{other}'. Type 'h' for help."),
    }
}

fn scan_and_print_protocol(
    workspace: &Path,
    session_filter: Option<&str>,
    seen_proto_seq: &mut BTreeMap<String, u64>,
    seen_waiting: &mut BTreeSet<String>,
    pending: &Arc<Mutex<Option<PendingAction>>>,
    is_initial: bool,
) -> usize {
    let mut printed = 0usize;

    for w in protocol::list_workspace_pending_approvals(workspace) {
        let sess = w["session"].as_str().unwrap_or(DEFAULT_SESSION_ID);
        if let Some(f) = session_filter {
            if !protocol::same_session(workspace, f, sess) {
                continue;
            }
        }
        let tool = w["call"]["tool"].as_str().unwrap_or("?");
        let key = format!("{}:{}:{}", sess, tool, w["waitingSinceMs"]);
        if seen_waiting.insert(key) {
            let rule_ids: Vec<&str> = w["violations"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v["id"].as_str().or_else(|| v["ruleId"].as_str()))
                        .collect()
                })
                .unwrap_or_default();
            let rules_s = rule_ids.join(", ");
            println!(
                "[WAIT ] [proto:{sess}] Tool '{tool}' PAUSED waiting for human approval (rules=[{rules_s}])"
            );
            let act = PendingAction {
                session_id: sess.to_string(),
                tool: tool.to_string(),
                rules: rules_s,
            };
            print_pending_banner(&act);
            if let Ok(mut g) = pending.lock() {
                *g = Some(act);
            }
            printed += 1;
        }
    }

    let Ok(logs) = protocol::list_workspace_protocol_logs(workspace) else {
        return printed;
    };
    for (sid, path) in logs {
        if let Some(f) = session_filter {
            if !protocol::same_session(workspace, f, &sid) {
                continue;
            }
        }
        let Ok(entries) = protocol::read_protocol_entries(&path) else {
            continue;
        };
        let last_seen = seen_proto_seq.get(&sid).copied().unwrap_or(0);
        let new_entries: Vec<&Value> = entries
            .iter()
            .filter(|e| e["seq"].as_u64().unwrap_or(0) > last_seen)
            .collect();
        if new_entries.is_empty() {
            continue;
        }
        let start_idx = if is_initial && new_entries.len() > 10 {
            new_entries.len() - 10
        } else {
            0
        };
        for e in &new_entries[start_idx..] {
            let seq = e["seq"].as_u64().unwrap_or(0);
            match e["kind"].as_str() {
                Some("check") => {
                    let allow = e["allow"].as_bool().unwrap_or(false);
                    let tool = e["call"]["tool"].as_str().unwrap_or("?");
                    let tag = if allow { "[ALLOW]" } else { "[BLOCK]" };
                    let viol = if allow {
                        String::new()
                    } else {
                        let ids: Vec<&str> = e["violations"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v["id"].as_str().or_else(|| v["ruleId"].as_str()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        format!("  violates [{}]", ids.join(", "))
                    };
                    println!("{tag} #{seq:<4} [{sid}] {tool}{viol}");
                    if !allow && e["violations"].to_string().contains("$host:approve") {
                        let act = PendingAction {
                            session_id: sid.clone(),
                            tool: tool.to_string(),
                            rules: viol.trim().to_string(),
                        };
                        if !is_initial {
                            print_pending_banner(&act);
                        }
                        if let Ok(mut g) = pending.lock() {
                            *g = Some(act);
                        }
                    }
                    printed += 1;
                }
                Some("commit") => {
                    let ok = e["event"]["ok"] == true;
                    let tool = e["event"]["call"]["tool"].as_str().unwrap_or("?");
                    let tag = if ok { "[DONE ]" } else { "[FAIL ]" };
                    println!("{tag} #{seq:<4} [{sid}] {tool}");
                    printed += 1;
                }
                Some("signal") => {
                    let tool = e["event"]["call"]["tool"].as_str().unwrap_or("?");
                    println!("[HOST ] #{seq:<4} [{sid}] {tool}");
                    if let Ok(mut g) = pending.lock() {
                        if g.as_ref()
                            .map(|p| protocol::same_session(workspace, &p.session_id, &sid))
                            .unwrap_or(false)
                        {
                            *g = None;
                        }
                    }
                    printed += 1;
                }
                _ => {}
            }
        }
        if let Some(last) = new_entries.last() {
            seen_proto_seq.insert(sid, last["seq"].as_u64().unwrap_or(last_seen));
        }
    }
    printed
}

fn print_pending_banner(act: &PendingAction) {
    println!(
        "  >>> [ACTION NEEDED | {}] Tool '{}' waiting for $host:approve ({}) -> press 'y' + Enter to hot-unblock!",
        act.session_id, act.tool, act.rules
    );
}
