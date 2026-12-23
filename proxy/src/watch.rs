use crate::audit::{read_audit_entries, AuditEntry};
use crate::canonicalizer::CanonicalAction;
use crate::daemon::DEFAULT_SESSION_ID;
use crate::store::FenceStore;
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
enum ActionKind {
    Approval(String),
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
    let mut store = FenceStore::open(workspace, kernel_bin, agents_md, plugins, base_audit_path)?
        .with_session(session_filter.map(|s| s.to_string()));

    let st = store.status()?;
    let enforce_mode = st["enforceMode"].as_str().unwrap_or("enforce");
    let phase = st["state"]["phase"].as_str().unwrap_or("unrestricted");

    println!("=== LeanAgentGuard Live Operator Cockpit (Zero-Daemon) ===");
    println!("Workspace : {}", workspace.display());
    println!("Mode      : {enforce_mode} | Phase: {phase}");
    if let Some(sf) = session_filter {
        println!("Session   : {sf}");
    } else {
        println!("Sessions  : all workspace sessions");
    }
    if !once {
        println!("Shortcuts : [y] approve pending | [c] continue-loop | [e [N]] extend-files | [d] declassify | [p <phase>] | [s] status | [q] quit");
    }
    println!("----------------------------------------------------------");

    let mut seen_seq: BTreeMap<String, u64> = BTreeMap::new();
    let pending: Arc<Mutex<Option<PendingAction>>> = Arc::new(Mutex::new(None));

    // Initial catch-up scan of existing audit entries.
    let initial_count = scan_and_print(
        &store,
        session_filter,
        &mut seen_seq,
        &pending,
        true,
    );
    if initial_count == 0 {
        println!("[IDLE ] No audit events recorded yet. Waiting for agent activity...");
    }

    if once {
        if let Ok(guard) = pending.lock() {
            if let Some(ref p) = *guard {
                print_pending_banner(p);
            }
        }
        return Ok(());
    }

    // Background polling thread (reads audit files cleanly every 200ms; zero background daemon left on exit).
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
        let Ok(bg_store) = FenceStore::open(
            &ws_bg,
            &k_bg,
            md_bg.as_deref(),
            &plugins_bg,
            &audit_bg,
        ) else {
            return;
        };
        while !stop_bg.load(Ordering::Relaxed) {
            let _ = scan_and_print(
                &bg_store,
                filter_bg.as_deref(),
                &mut seen_seq,
                &pending_bg,
                false,
            );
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

        handle_cockpit_command(cmd, &mut store, &pending, session_filter);
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = poller.join();
    println!("Closed LeanAgentGuard cockpit.");
    Ok(())
}

fn handle_cockpit_command(
    cmd: &str,
    store: &mut FenceStore,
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
    store.set_session(target_session.clone());

    match parts[0] {
        "y" | "yes" | "approve" => {
            let tag_opt = if parts.len() >= 2 {
                Some(parts[1].to_string())
            } else {
                match current_pending.as_ref().map(|p| &p.kind) {
                    Some(ActionKind::Approval(tag)) => Some(tag.clone()),
                    _ => None,
                }
            };
            let Some(tag) = tag_opt else {
                println!("[INFO ] No pending approval tag. Usage: y <APPROVAL_TAG>");
                return;
            };
            match store.grant_approval(&tag) {
                Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                    println!(
                        "[OK   ] Granted single-use approval '{tag}' (session={}). Agent can retry now!",
                        target_session.as_deref().unwrap_or(DEFAULT_SESSION_ID)
                    );
                    if let Ok(mut g) = pending.lock() {
                        *g = None;
                    }
                }
                Ok(resp) => println!("[ERR  ] Approval failed: {resp}"),
                Err(e) => println!("[ERR  ] Approval error: {e}"),
            }
        }
        "c" | "continue" | "continue-loop" => match store.reset_write_streak() {
            Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                println!("[OK   ] Reset anti-loop write streak (HostEvent.resetWriteStreak).");
                if let Ok(mut g) = pending.lock() {
                    *g = None;
                }
            }
            Ok(resp) => println!("[ERR  ] continue-loop failed: {resp}"),
            Err(e) => println!("[ERR  ] continue-loop error: {e}"),
        },
        "e" | "extend" | "extend-files" => {
            let extra: u64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
            match store.extend_blast_radius(extra) {
                Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                    println!("[OK   ] Extended blast-radius file cap by +{extra}.");
                    if let Ok(mut g) = pending.lock() {
                        *g = None;
                    }
                }
                Ok(resp) => println!("[ERR  ] extend-files failed: {resp}"),
                Err(e) => println!("[ERR  ] extend-files error: {e}"),
            }
        }
        "d" | "declassify" => match store.declassify() {
            Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                println!("[OK   ] Cleared secret taint (HostEvent.declassify).");
                if let Ok(mut g) = pending.lock() {
                    *g = None;
                }
            }
            Ok(resp) => println!("[ERR  ] declassify failed: {resp}"),
            Err(e) => println!("[ERR  ] declassify error: {e}"),
        },
        "p" | "phase" => {
            let Some(ph) = parts.get(1) else {
                println!("[INFO ] Usage: p <unrestricted|explore|implement|verify|release>");
                return;
            };
            match store.set_phase(ph) {
                Ok(resp) if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
                    println!("[OK   ] Switched workflow phase -> '{ph}'.");
                }
                Ok(resp) => println!("[ERR  ] phase failed: {resp}"),
                Err(e) => println!("[ERR  ] phase error: {e}"),
            }
        }
        "s" | "status" => match store.status() {
            Ok(st) => {
                let s = &st["state"];
                println!(
                    "[STATE] session={} mode={} phase={} steps={} tainted={} testsPassed={} files={} streak={}",
                    st["sessionId"].as_str().unwrap_or("default"),
                    st["enforceMode"].as_str().unwrap_or("enforce"),
                    s["phase"].as_str().unwrap_or("unrestricted"),
                    s["stepCount"].as_u64().unwrap_or(0),
                    s["secretTainted"].as_bool().unwrap_or(false),
                    s["testsPassed"].as_bool().unwrap_or(false),
                    s["modifiedFiles"].as_array().map(|a| a.len()).unwrap_or(0),
                    s["consecutiveSameFileWrites"].as_u64().unwrap_or(0),
                );
            }
            Err(e) => println!("[ERR  ] status error: {e}"),
        },
        "h" | "?" | "help" => {
            println!("Shortcuts:");
            println!("  y [TAG]    Grant single-use approval for pending block (or explicit TAG)");
            println!("  c          continue-loop (reset consecutive same-file write streak)");
            println!("  e [N]      extend-files (raise blast-radius cap by +N, default 5)");
            println!("  d          declassify (clear secret taint without wiping session)");
            println!("  p <PHASE>  set phase (unrestricted|explore|implement|verify|release)");
            println!("  s          show live session status");
            println!("  q          quit cockpit");
        }
        other => {
            println!("[INFO ] Unknown shortcut '{other}'. Type 'h' for help.");
        }
    }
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
    if printed > 0 && !is_initial {
        print!("watch> ");
        let _ = io::stdout().flush();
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
