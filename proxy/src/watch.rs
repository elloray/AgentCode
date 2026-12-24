use crate::audit::{read_audit_entries, AuditEntry};
use crate::canonicalizer::CanonicalAction;
use crate::daemon::DEFAULT_SESSION_ID;
use crate::protocol;
use crate::store::FenceStore;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
enum ActionKind {
    Approval(String),
    ProtocolApproval { tool: String, rules: String },
    AntiLoop,
    BlastRadius,
    SecretTaint,
}

#[derive(Debug, Clone)]
struct PendingAction {
    session_id: String,
    kind: ActionKind,
}

/// Runs the Zero-Daemon Live Interactive Operator Cockpit (`agent-guard-proxy watch`).
///
/// Tails all session SHA-256 audit logs for the workspace, prints real-time ALLOW / DENY / OBSERVE / HOST
/// events, and provides single-key interactive shortcuts (`y`, `c`, `e`, `d`, `p <phase>`, `s`, `q`)
/// so operators can approve blocked actions or clear checkpoints without copy-pasting long CLI commands.
#[allow(clippy::too_many_arguments)]
pub fn run_watch_cockpit(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    plugins: &[String],
    base_audit_path: &Path,
    session_filter: Option<&str>,
    once: bool,
) -> Result<(), String> {
    let proto_spec = protocol::load_spec(workspace, agents_md).ok().flatten();
    let has_legacy = protocol::workspace_has_legacy_guard_block(workspace, agents_md);
    let pure_protocol = proto_spec.is_some() && !has_legacy;

    let mut store: Option<FenceStore> = if pure_protocol {
        None
    } else {
        Some(
            FenceStore::open(workspace, kernel_bin, agents_md, plugins, base_audit_path)?
                .with_session(session_filter.map(|s| s.to_string())),
        )
    };

    println!("=== agents.lean Live Operator Cockpit (Zero-Daemon) ===");
    println!("Workspace : {}", workspace.display());
    if pure_protocol {
        let mode = if proto_spec.as_ref().map(|s| s.observe_mode).unwrap_or(false) {
            "observe"
        } else {
            "enforce"
        };
        let rule_cnt = protocol::status_summary(workspace, kernel_bin, agents_md, session_filter)
            .ok()
            .and_then(|st| st["ruleCount"].as_u64())
            .unwrap_or(0);
        println!("Engine    : Universal Protocol (agent-protocol) | Mode: {mode} | Rules: {rule_cnt}");
    } else if let Some(s) = &mut store {
        let st = s.status()?;
        let enforce_mode = st["enforceMode"].as_str().unwrap_or("enforce");
        let phase = st["state"]["phase"].as_str().unwrap_or("unrestricted");
        println!(
            "Engine    : {} | Mode: {enforce_mode} | Phase: {phase}",
            if proto_spec.is_some() {
                "Universal Protocol (agent-protocol) + Legacy Fence"
            } else {
                "Legacy Fence (agent-guard)"
            }
        );
    }
    if let Some(sf) = session_filter {
        println!("Session   : {sf}");
    } else {
        println!("Sessions  : all workspace sessions");
    }
    if !once {
        if pure_protocol {
            println!("Shortcuts : [y] approve/hot-unblock | [t] test_pass | [c] reset-loop | [d] declassify | [p <phase>] | [s] status | [q] quit");
        } else {
            println!("Shortcuts : [y] approve/hot-unblock | [t] test_pass | [c] reset-loop | [e [N]] extend-files | [d] declassify | [p <phase>] | [s] status | [q] quit");
        }
    }
    println!("----------------------------------------------------------");

    let mut seen_seq: BTreeMap<String, u64> = BTreeMap::new();
    let mut seen_proto_seq: BTreeMap<String, u64> = BTreeMap::new();
    let mut seen_waiting: BTreeSet<String> = BTreeSet::new();
    let pending: Arc<Mutex<Option<PendingAction>>> = Arc::new(Mutex::new(None));

    // Initial catch-up scan of protocol logs (and legacy audit entries only when legacy block exists).
    let mut initial_count = scan_and_print_protocol(
        workspace,
        session_filter,
        &mut seen_proto_seq,
        &mut seen_waiting,
        &pending,
        true,
    );
    if let Some(s) = &store {
        initial_count += scan_and_print(s, session_filter, &mut seen_seq, &pending, true);
    }
    if initial_count == 0 {
        println!("[IDLE ] No protocol or audit events recorded yet. Waiting for agent activity...");
    }

    if once {
        if let Ok(guard) = pending.lock() {
            if let Some(ref p) = *guard {
                print_pending_banner(p);
            }
        }
        return Ok(());
    }

    // Background polling thread (reads protocol + audit files every 200ms; zero background daemon left on exit).
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);
    let pending_bg = Arc::clone(&pending);
    let ws_bg = workspace.to_path_buf();
    let k_bg = kernel_bin.to_path_buf();
    let md_bg = agents_md.map(Path::to_path_buf);
    let plugins_bg = plugins.to_vec();
    let audit_bg = base_audit_path.to_path_buf();
    let filter_bg = session_filter.map(|s| s.to_string());

    let poller = thread::spawn(move || {
        let bg_store = if pure_protocol {
            None
        } else {
            FenceStore::open(
                &ws_bg,
                &k_bg,
                md_bg.as_deref(),
                &plugins_bg,
                &audit_bg,
            )
            .ok()
        };
        while !stop_bg.load(Ordering::Relaxed) {
            let mut printed = scan_and_print_protocol(
                &ws_bg,
                filter_bg.as_deref(),
                &mut seen_proto_seq,
                &mut seen_waiting,
                &pending_bg,
                false,
            );
            if let Some(ref bs) = bg_store {
                printed += scan_and_print(
                    bs,
                    filter_bg.as_deref(),
                    &mut seen_seq,
                    &pending_bg,
                    false,
                );
            }
            if printed > 0 {
                print!("watch> ");
                let _ = io::stdout().flush();
            }
            thread::sleep(Duration::from_millis(200));
        }
    });

    // Main thread: read interactive operator commands from stdin.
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
            &mut store,
            &pending,
            session_filter,
        );
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = poller.join();
    println!("Closed agents.lean cockpit.");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_cockpit_command(
    cmd: &str,
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    store: &mut Option<FenceStore>,
    pending: &Arc<Mutex<Option<PendingAction>>>,
    session_filter: Option<&str>,
) {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return;
    }

    let current_pending = pending.lock().ok().and_then(|g| g.clone());
    let target_session = session_filter
        .map(|s| s.to_string())
        .or_else(|| current_pending.as_ref().map(|p| p.session_id.clone()));
    let proto_sess = target_session
        .as_deref()
        .filter(|s| *s != DEFAULT_SESSION_ID);
    if let Some(s) = store.as_mut() {
        s.set_session(target_session.clone());
    }

    match parts[0] {
        "y" | "yes" | "approve" => {
            let explicit_tag = parts.get(1).map(|s| (*s).to_string());
            let mut did_any = false;
            // 1. Hot-unblock protocol `$host:approve` whenever protocol spec is active!
            let approve_args = match &explicit_tag {
                Some(t) => json!({"tag": t}),
                None => json!({}),
            };
            if let Ok(Some(out)) = protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "approve",
                approve_args,
            ) {
                println!(
                    "[OK   ] Recorded trusted protocol signal '$host:approve' (seq=#{}). Paused tool call will hot-unblock!",
                    out.seq
                );
                did_any = true;
            }
            // 2. Also grant legacy approval if a legacy FenceStore is active and a tag is pending/passed
            if let Some(s) = store.as_mut() {
                let legacy_tag = explicit_tag.or_else(|| match current_pending.as_ref().map(|p| &p.kind) {
                    Some(ActionKind::Approval(tag)) => Some(tag.clone()),
                    _ => None,
                });
                if let Some(tag) = legacy_tag {
                    match s.grant_approval(&tag) {
                        Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                            println!(
                                "[OK   ] Granted legacy single-use approval '{tag}' (session={}).",
                                target_session.as_deref().unwrap_or(DEFAULT_SESSION_ID)
                            );
                            did_any = true;
                        }
                        Ok(resp) if !did_any => println!("[ERR  ] Approval failed: {resp}"),
                        Err(e) if !did_any => println!("[ERR  ] Approval error: {e}"),
                        _ => {}
                    }
                }
            }
            if did_any {
                if let Ok(mut g) = pending.lock() {
                    *g = None;
                }
            } else {
                println!("[INFO ] No pending approval tag or active agent-protocol. Usage: y [APPROVAL_TAG]");
            }
        }
        "t" | "test" | "test-pass" => {
            let mut did = false;
            if let Ok(Some(out)) = protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "test_pass",
                json!({"source": "watch_cockpit"}),
            ) {
                println!("[OK   ] Recorded protocol '$host:test_pass' (seq=#{}).", out.seq);
                did = true;
            }
            if let Some(s) = store.as_mut() {
                if let Ok(resp) = s.record_test_pass() {
                    if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) && !did {
                        println!("[OK   ] Recorded legacy HostEvent.recordTestPass.");
                    }
                }
            }
        }
        "c" | "continue" | "continue-loop" => {
            let mut did = false;
            if let Ok(Some(out)) = protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "reset_loop",
                json!({}),
            ) {
                println!("[OK   ] Recorded protocol '$host:reset_loop' (seq=#{}).", out.seq);
                did = true;
            }
            if let Some(s) = store.as_mut() {
                match s.reset_write_streak() {
                    Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                        println!("[OK   ] Reset anti-loop write streak (HostEvent.resetWriteStreak).");
                        did = true;
                    }
                    Ok(resp) if !did => println!("[ERR  ] continue-loop failed: {resp}"),
                    Err(e) if !did => println!("[ERR  ] continue-loop error: {e}"),
                    _ => {}
                }
            }
            if did {
                if let Ok(mut g) = pending.lock() {
                    *g = None;
                }
            }
        }
        "e" | "extend" | "extend-files" => {
            let extra: u64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
            if let Some(s) = store.as_mut() {
                match s.extend_blast_radius(extra) {
                    Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                        println!("[OK   ] Extended blast-radius file cap by +{extra}.");
                        if let Ok(mut g) = pending.lock() {
                            *g = None;
                        }
                    }
                    Ok(resp) => println!("[ERR  ] extend-files failed: {resp}"),
                    Err(e) => println!("[ERR  ] extend-files error: {e}"),
                }
            } else {
                println!("[INFO ] 'extend-files' applies to legacy agent-guard only; in agent-protocol use 'signal reset_loop' or adjust the limit rule.");
            }
        }
        "d" | "declassify" => {
            let mut did = false;
            if let Ok(Some(out)) = protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "declassify",
                json!({}),
            ) {
                println!("[OK   ] Recorded protocol '$host:declassify' (seq=#{}).", out.seq);
                did = true;
            }
            if let Some(s) = store.as_mut() {
                match s.declassify() {
                    Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                        println!("[OK   ] Cleared secret taint (HostEvent.declassify).");
                        did = true;
                    }
                    Ok(resp) if !did => println!("[ERR  ] declassify failed: {resp}"),
                    Err(e) if !did => println!("[ERR  ] declassify error: {e}"),
                    _ => {}
                }
            }
            if did {
                if let Ok(mut g) = pending.lock() {
                    *g = None;
                }
            }
        }
        "p" | "phase" => {
            let Some(ph) = parts.get(1) else {
                println!("[INFO ] Usage: p <unrestricted|explore|implement|verify|release>");
                return;
            };
            if let Ok(Some(out)) = protocol::record_host_signal(
                workspace,
                kernel_bin,
                agents_md,
                proto_sess,
                "phase",
                json!({"phase": ph}),
            ) {
                println!("[OK   ] Recorded protocol '$host:phase' -> '{ph}' (seq=#{}).", out.seq);
            }
            if let Some(s) = store.as_mut() {
                match s.set_phase(ph) {
                    Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                        println!("[OK   ] Switched workflow phase -> '{ph}'.");
                    }
                    Ok(resp) => println!("[ERR  ] phase failed: {resp}"),
                    Err(e) => println!("[ERR  ] phase error: {e}"),
                }
            }
        }
        "s" | "status" => {
            if let Ok(pst) = protocol::status_summary(workspace, kernel_bin, agents_md, proto_sess) {
                if pst["active"] == true {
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
            if let Some(s) = store.as_mut() {
                match s.status() {
                    Ok(st) => {
                        let ls = &st["state"];
                        println!(
                            "[STATE] session={} mode={} phase={} steps={} tainted={} testsPassed={} files={} streak={}",
                            st["sessionId"].as_str().unwrap_or("default"),
                            st["enforceMode"].as_str().unwrap_or("enforce"),
                            ls["phase"].as_str().unwrap_or("unrestricted"),
                            ls["stepCount"].as_u64().unwrap_or(0),
                            ls["secretTainted"].as_bool().unwrap_or(false),
                            ls["testsPassed"].as_bool().unwrap_or(false),
                            ls["modifiedFiles"].as_array().map(|a| a.len()).unwrap_or(0),
                            ls["consecutiveSameFileWrites"].as_u64().unwrap_or(0),
                        );
                    }
                    Err(e) => println!("[ERR  ] status error: {e}"),
                }
            }
        }
        "h" | "?" | "help" => {
            println!("Shortcuts:");
            println!("  y [TAG]    Grant single-use approval / hot-unblock paused protocol tool call");
            println!("  t          record $host:test_pass (verified tests passed)");
            println!("  c          continue-loop / $host:reset_loop");
            println!("  e [N]      extend-files (raise blast-radius cap by +N, default 5)");
            println!("  d          declassify / $host:declassify (clear secret taint)");
            println!("  p <PHASE>  set phase / $host:phase");
            println!("  s          show live Lean 4 protocol & legacy session status");
            println!("  q          quit cockpit");
        }
        other => {
            println!("[INFO ] Unknown shortcut '{other}'. Type 'h' for help.");
        }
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

    // 1. Check live blocking `wait_approval_secs` files first!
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
                kind: ActionKind::ProtocolApproval {
                    tool: tool.to_string(),
                    rules: rules_s,
                },
            };
            print_pending_banner(&act);
            if let Ok(mut g) = pending.lock() {
                *g = Some(act);
            }
            printed += 1;
        }
    }

    // 2. Tail protocol JSONL logs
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
                    let tag = if allow { "[P-OK ]" } else { "[P-BLK]" };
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
                    println!("{tag} #{seq:<4} [proto:{sid}] {tool}{viol}");
                    if !allow && e["violations"].to_string().contains("$host:approve") {
                        let act = PendingAction {
                            session_id: sid.clone(),
                            kind: ActionKind::ProtocolApproval {
                                tool: tool.to_string(),
                                rules: viol.trim().to_string(),
                            },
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
                    let tag = if ok { "[PDONE]" } else { "[PFAIL]" };
                    println!("{tag} #{seq:<4} [proto:{sid}] {tool}");
                    printed += 1;
                }
                Some("signal") => {
                    let tool = e["event"]["call"]["tool"].as_str().unwrap_or("?");
                    println!("[PHOST] #{seq:<4} [proto:{sid}] {tool}");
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

fn scan_and_print(
    store: &FenceStore,
    session_filter: Option<&str>,
    seen_seq: &mut BTreeMap<String, u64>,
    pending: &Arc<Mutex<Option<PendingAction>>>,
    is_initial: bool,
) -> usize {
    let mut printed = 0usize;
    let paths: Vec<(String, PathBuf)> = store
        .list_session_audit_paths()
        .into_iter()
        .filter(|(sid, _)| session_filter.map(|f| f == sid).unwrap_or(true))
        .collect();

    for (sid, path) in paths {
        if !path.exists() {
            continue;
        }
        let Ok(entries) = read_audit_entries(&path) else {
            continue;
        };
        let last_seen = seen_seq.get(&sid).copied().unwrap_or(0);
        // On initial catch-up, show the most recent 10 entries per session so long logs stay clean.
        let new_entries: Vec<&AuditEntry> = entries
            .iter()
            .filter(|e| e.seq > last_seen)
            .collect();
        if new_entries.is_empty() {
            continue;
        }
        let start_idx = if is_initial && new_entries.len() > 10 {
            new_entries.len() - 10
        } else {
            0
        };
        for entry in &new_entries[start_idx..] {
            print_audit_line(&sid, entry);
            if let Some(act) = classify_pending_action(&sid, entry) {
                if !is_initial {
                    print_pending_banner(&act);
                }
                if let Ok(mut g) = pending.lock() {
                    *g = Some(act);
                }
            } else if entry.kind != "eval" {
                // Host event likely resolved the pending action.
                if let Ok(mut g) = pending.lock() {
                    if g.as_ref().map(|p| p.session_id == sid).unwrap_or(false) {
                        *g = None;
                    }
                }
            }
            printed += 1;
        }
        if let Some(last) = new_entries.last() {
            seen_seq.insert(sid, last.seq);
        }
    }
    printed
}

fn classify_pending_action(sid: &str, entry: &AuditEntry) -> Option<PendingAction> {
    if entry.kind != "eval" || entry.decision.as_deref() != Some("deny") {
        return None;
    }
    if let Some(ref tag) = entry.needed_approval {
        return Some(PendingAction {
            session_id: sid.to_string(),
            kind: ActionKind::Approval(tag.clone()),
        });
    }
    match entry.violation_code.as_deref() {
        Some("writeLoopCircuitBroken") | Some("writeLoopExceeded") => Some(PendingAction {
            session_id: sid.to_string(),
            kind: ActionKind::AntiLoop,
        }),
        Some("blastRadiusExceeded") => Some(PendingAction {
            session_id: sid.to_string(),
            kind: ActionKind::BlastRadius,
        }),
        Some("taintExfiltrationBlocked")
        | Some("secretTaintExfilBlocked")
        | Some("secretTaintMcpBlocked") => Some(PendingAction {
            session_id: sid.to_string(),
            kind: ActionKind::SecretTaint,
        }),
        _ => None,
    }
}

fn print_pending_banner(act: &PendingAction) {
    match &act.kind {
        ActionKind::Approval(tag) => {
            println!(
                "  >>> [ACTION NEEDED | session={}] Approval required: '{tag}' -> press 'y' + Enter to grant once!",
                act.session_id
            );
        }
        ActionKind::ProtocolApproval { tool, rules } => {
            println!(
                "  >>> [ACTION NEEDED | proto:{}] Tool '{tool}' waiting for $host:approve ({rules}) -> press 'y' + Enter to hot-unblock!",
                act.session_id
            );
        }
        ActionKind::AntiLoop => {
            println!(
                "  >>> [ACTION NEEDED | session={}] Anti-loop tripped -> press 'c' + Enter (continue-loop) after review!",
                act.session_id
            );
        }
        ActionKind::BlastRadius => {
            println!(
                "  >>> [ACTION NEEDED | session={}] Blast-radius cap reached -> press 'e' + Enter (+5 files) after review!",
                act.session_id
            );
        }
        ActionKind::SecretTaint => {
            println!(
                "  >>> [ACTION NEEDED | session={}] Session tainted by secret read -> press 'd' + Enter (declassify) ONLY if safe!",
                act.session_id
            );
        }
    }
}

fn print_audit_line(sid: &str, e: &AuditEntry) {
    let tag = match (e.kind.as_str(), e.decision.as_deref()) {
        ("eval", Some("allow")) => "[ALLOW]",
        ("eval", Some("deny")) if e.channel.ends_with(":observe") => "[OBS! ]",
        ("eval", Some("deny")) => "[DENY ]",
        _ => "[HOST ]",
    };
    let summary = match e.kind.as_str() {
        "eval" => e
            .action
            .as_ref()
            .map(fmt_action)
            .unwrap_or_else(|| "eval".to_string()),
        "grantApproval" => format!("grantApproval({})", e.approval_tag.as_deref().unwrap_or("?")),
        "setPhase" => format!("setPhase({})", e.phase.as_deref().unwrap_or("?")),
        "extendBlastRadius" => format!("extendBlastRadius(+{})", e.extra_files.unwrap_or(0)),
        "recordMilestone" => format!("recordMilestone({})", e.milestone.as_deref().unwrap_or("?")),
        other => other.to_string(),
    };
    let thm_suffix = e
        .theorem
        .as_deref()
        .map(|t| format!("  (theorem={t})"))
        .unwrap_or_default();
    println!(
        "{tag} #{:<4} [{sid}|{}] {summary}{thm_suffix}",
        e.seq, e.channel
    );
}

fn fmt_action(a: &CanonicalAction) -> String {
    match a {
        CanonicalAction::FsRead { path } => format!("fsRead /{}", path.join("/")),
        CanonicalAction::FsWrite { path } => format!("fsWrite /{}", path.join("/")),
        CanonicalAction::FsCreate { path } => format!("fsCreate /{}", path.join("/")),
        CanonicalAction::FsDelete { path } => format!("fsDelete /{}", path.join("/")),
        CanonicalAction::GitRead { op, .. } => format!("gitRead ({op})"),
        CanonicalAction::GitPush { branch, force, .. } => {
            if *force {
                format!("gitPush {branch} --force")
            } else {
                format!("gitPush {branch}")
            }
        }
        CanonicalAction::HttpRequest { host, method, .. } => format!("http {method} {host}"),
        CanonicalAction::SqlQuery { table, destructive } => {
            if *destructive {
                format!("sql MUTATE {table}")
            } else {
                format!("sql SELECT {table}")
            }
        }
        CanonicalAction::McpTool {
            server,
            tool,
            capability,
        } => format!("mcp {server}.{tool} [{capability}]"),
        CanonicalAction::Unknown { tool_name } => format!("unknown ({tool_name})"),
    }
}
