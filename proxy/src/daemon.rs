use crate::agents_md::load_policy_for_workspace;
use crate::audit::{sha256_hex, AuditLogWriter};
use crate::canonicalizer::{
    canonicalize_mcp_tool_call_full, canonicalize_path, CanonicalAction, PolicyConfig,
    ToolCapabilityRule,
};
use crate::kernel_client::{EvalResponse, KernelClient};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_SESSION_ID: &str = "default";

/// Deterministic workspace hash (16 hex chars) so Unix socket paths stay well below macOS's 104-byte limit.
pub fn workspace_id(workspace: &Path) -> Result<String, String> {
    let segs = canonicalize_path(workspace, workspace)?;
    let canonical = format!("/{}", segs.join("/"));
    Ok(sha256_hex(canonical.as_bytes())[..16].to_string())
}

pub fn runtime_base_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("AGENT_GUARD_HOME") {
        return PathBuf::from(custom);
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".agent-guard");
    }
    PathBuf::from(".agent-guard")
}

pub fn default_socket_path(workspace: &Path) -> Result<PathBuf, String> {
    let id = workspace_id(workspace)?;
    Ok(runtime_base_dir().join("run").join(format!("{id}.sock")))
}

pub fn default_audit_path(workspace: &Path) -> Result<PathBuf, String> {
    let id = workspace_id(workspace)?;
    Ok(runtime_base_dir()
        .join("audit")
        .join(format!("{id}.jsonl")))
}

/// Computes the audit log file path for a specific `session_id` derived from `base_audit_path`.
/// `"default"` uses `base_audit_path` verbatim; any other session gets an isolated sibling file.
pub fn audit_path_for_session(base_audit_path: &Path, session_id: &str) -> PathBuf {
    if session_id.is_empty() || session_id == DEFAULT_SESSION_ID {
        return base_audit_path.to_path_buf();
    }
    let sid_hash = &sha256_hex(session_id.as_bytes())[..12];
    let stem = base_audit_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("audit");
    let file_name = format!("{stem}-s-{sid_hash}.jsonl");
    match base_audit_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

/// Auto-discover `agent-guard-kernel` so users rarely have to pass `--kernel` manually.
pub fn resolve_kernel_binary(explicit: Option<&Path>, workspace: &Path) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("specified Lean 4 kernel '{}' does not exist", p.display()));
    }

    if let Ok(env_p) = std::env::var("AGENT_GUARD_KERNEL") {
        let p = PathBuf::from(env_p);
        if p.exists() {
            return Ok(p);
        }
    }

    // 1. Sibling binary next to `agent-guard-proxy` or standard repo Cargo layout.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("agent-guard-kernel");
            if sibling.exists() {
                return Ok(sibling);
            }
            // <repo>/proxy/target/release/agent-guard-proxy -> <repo>/kernel/.lake/build/bin/agent-guard-kernel
            let repo_candidate = dir
                .join("..")
                .join("..")
                .join("..")
                .join("kernel")
                .join(".lake")
                .join("build")
                .join("bin")
                .join("agent-guard-kernel");
            if repo_candidate.exists() {
                return Ok(std::fs::canonicalize(&repo_candidate).unwrap_or(repo_candidate));
            }
        }
    }

    // 2. Inside workspace repo build directory.
    let ws_candidate = workspace
        .join("kernel")
        .join(".lake")
        .join("build")
        .join("bin")
        .join("agent-guard-kernel");
    if ws_candidate.exists() {
        return Ok(ws_candidate);
    }

    // 3. Search PATH.
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("agent-guard-kernel");
            if candidate.exists() {
                return Ok(candidate);
            }
        }
    }

    Err(
        "could not locate 'agent-guard-kernel' binary. Pass --kernel <PATH>, set AGENT_GUARD_KERNEL, \
         or build via './scripts/build.sh'."
            .to_string(),
    )
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("failed to create directory '{}': {e}", path.display()))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    Ok(())
}

struct SessionRuntime {
    kernel: KernelClient,
    audit: AuditLogWriter,
    audit_path: PathBuf,
    parent_session: Option<String>,
    used: bool,
}

struct DaemonState {
    workspace: PathBuf,
    kernel_bin: PathBuf,
    policy: PolicyConfig,
    plugins: Vec<String>,
    safe_commands: Vec<String>,
    tool_capabilities: Vec<ToolCapabilityRule>,
    policy_source: String,
    socket_path: PathBuf,
    base_audit_path: PathBuf,
    sessions: BTreeMap<String, SessionRuntime>,
}

fn is_prefix_segs(pref: &[String], path: &[String]) -> bool {
    pref.len() <= path.len() && pref.iter().zip(path.iter()).all(|(a, b)| a == b)
}

/// Rust mirror of Lean 4 `scopeIsSubset` (proven sound by `subagent_scope_attenuation_sound`).
fn scope_is_subset(child_scopes: &[Vec<String>], parent_scopes: &[Vec<String>]) -> bool {
    if parent_scopes.is_empty() {
        return true;
    }
    if child_scopes.is_empty() {
        return false;
    }
    child_scopes
        .iter()
        .all(|c| parent_scopes.iter().any(|p| is_prefix_segs(p, c)))
}

impl DaemonState {
    fn get_or_spawn_session(&mut self, sid: &str) -> Result<&mut SessionRuntime, String> {
        if !self.sessions.contains_key(sid) {
            let ap = audit_path_for_session(&self.base_audit_path, sid);
            let kernel = KernelClient::spawn(&self.kernel_bin, &self.policy, &self.plugins)?;
            let audit = AuditLogWriter::open_or_create(&ap)?;
            self.sessions.insert(
                sid.to_string(),
                SessionRuntime {
                    kernel,
                    audit,
                    audit_path: ap,
                    parent_session: None,
                    used: false,
                },
            );
        }
        self.sessions
            .get_mut(sid)
            .ok_or_else(|| format!("internal session lookup error for '{sid}'"))
    }

    /// Resolve target session for operator commands (`status`, `approve`, `phase`, `lockScope`, etc.).
    /// - Explicit `sessionId` is always honored strictly.
    /// - Omitted `sessionId`: uses `"default"` if it has been used or no other session exists;
    ///   auto-selects the sole active non-default session (e.g. a single Claude Code window);
    ///   fails closed if multiple distinct sessions are active so approvals never hit the wrong agent!
    fn resolve_operator_session_id(&self, explicit: Option<&str>) -> Result<String, String> {
        if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(s.to_string());
        }
        let default_used = self
            .sessions
            .get(DEFAULT_SESSION_ID)
            .map(|r| r.used)
            .unwrap_or(false);
        if default_used {
            return Ok(DEFAULT_SESSION_ID.to_string());
        }
        let active_named: Vec<&String> = self
            .sessions
            .iter()
            .filter(|(k, v)| k.as_str() != DEFAULT_SESSION_ID && v.used)
            .map(|(k, _)| k)
            .collect();
        match active_named.as_slice() {
            [] => Ok(DEFAULT_SESSION_ID.to_string()),
            [sole] => Ok((*sole).clone()),
            many => {
                let ids: Vec<&str> = many.iter().map(|s| s.as_str()).collect();
                Err(format!(
                    "multiple active sessions detected ({:?}); specify '--session <ID>' (or inspect via 'agent-guard-proxy sessions')",
                    ids
                ))
            }
        }
    }
}

/// Runs the authoritative local Unix-socket Runtime Fence Daemon for a workspace.
///
/// All channels — Claude Code / Cursor `PreToolUse` hooks, MCP stdio proxies, and operator CLI
/// (`phase`, `lock-scope`, `approve`, `run-test`, `status`, `sessions`, `reset`) — connect here.
/// Each distinct `session_id` gets its own isolated warm Lean 4 kernel & SHA-256 audit log
/// sharing the same compiled `AGENTS.md` policy contract.
pub fn serve_daemon(
    workspace: &Path,
    kernel_bin: &Path,
    agents_md: Option<&Path>,
    cli_plugins: &[String],
    socket_path: &Path,
    audit_path: &Path,
) -> Result<(), String> {
    let compiled = load_policy_for_workspace(workspace, agents_md)?;
    let mut plugins = compiled.plugins.clone();
    for p in cli_plugins {
        if !plugins.contains(p) {
            plugins.push(p.clone());
        }
    }

    if let Some(parent) = socket_path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Some(parent) = audit_path.parent() {
        ensure_private_dir(parent)?;
    }

    // Check whether an active daemon is already listening on this socket.
    if socket_path.exists() {
        if UnixStream::connect(socket_path).is_ok() {
            return Err(format!(
                "a LeanAgentGuard fence daemon is already running at '{}'",
                socket_path.display()
            ));
        }
        let _ = std::fs::remove_file(socket_path);
    }

    // Validate & pre-warm the default session kernel up front so policy errors fail immediately at startup.
    let default_kernel = KernelClient::spawn(kernel_bin, &compiled.policy, &plugins)?;
    let default_audit = AuditLogWriter::open_or_create(audit_path)?;
    let mut sessions = BTreeMap::new();
    sessions.insert(
        DEFAULT_SESSION_ID.to_string(),
        SessionRuntime {
            kernel: default_kernel,
            audit: default_audit,
            audit_path: audit_path.to_path_buf(),
            parent_session: None,
            used: false,
        },
    );

    let mut state = DaemonState {
        workspace: workspace.to_path_buf(),
        kernel_bin: kernel_bin.to_path_buf(),
        policy: compiled.policy,
        plugins,
        safe_commands: compiled.safe_commands,
        tool_capabilities: compiled.tool_capabilities,
        policy_source: compiled.source_file,
        socket_path: socket_path.to_path_buf(),
        base_audit_path: audit_path.to_path_buf(),
        sessions,
    };

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed to bind Unix socket '{}': {e}", socket_path.display()))?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));

    eprintln!(
        "[LeanAgentGuard Daemon] Listening on {} | workspace={} | policy={} | safe_commands={:?} | audit={}",
        socket_path.display(),
        workspace.display(),
        state.policy_source,
        state.safe_commands,
        audit_path.display()
    );

    let mut running = true;
    while running {
        let (stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("[LeanAgentGuard Daemon] accept error: {e}");
                continue;
            }
        };

        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| format!("failed cloning unix stream: {e}"))?,
        );
        let mut writer = stream;
        let mut line = String::new();

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let req: Value = match serde_json::from_str(trimmed) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = send_json_line(
                                &mut writer,
                                &json!({"ok": false, "error": format!("bad json: {e}")}),
                            );
                            continue;
                        }
                    };

                    let (resp, should_stop) = handle_daemon_request(&req, &mut state);
                    let _ = send_json_line(&mut writer, &resp);
                    if should_stop {
                        running = false;
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn handle_daemon_request(req: &Value, state: &mut DaemonState) -> (Value, bool) {
    let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
    let channel = req
        .get("channel")
        .and_then(|v| v.as_str())
        .unwrap_or("client");
    let req_session = req
        .get("sessionId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match cmd {
        "ping" => (
            json!({
                "ok": true,
                "cmd": "ping",
                "workspace": state.workspace.display().to_string(),
                "socket": state.socket_path.display().to_string(),
                "auditLog": state.base_audit_path.display().to_string(),
                "sessionCount": state.sessions.len(),
            }),
            false,
        ),

        "listSessions" => {
            let mut list = Vec::new();
            for (sid, rt) in &mut state.sessions {
                let st = rt.kernel.status().unwrap_or_else(|_| json!({}));
                list.push(json!({
                    "sessionId": sid,
                    "parentSession": rt.parent_session,
                    "used": rt.used,
                    "auditLog": rt.audit_path.display().to_string(),
                    "state": st.get("state").cloned().unwrap_or(Value::Null),
                }));
            }
            (
                json!({
                    "ok": true,
                    "cmd": "listSessions",
                    "workspace": state.workspace.display().to_string(),
                    "sessions": list,
                }),
                false,
            )
        }

        "evalTool" => {
            let sid = req_session.unwrap_or(DEFAULT_SESSION_ID).to_string();
            let tool_name = req
                .get("toolName")
                .and_then(|v| v.as_str())
                .unwrap_or("<missing>");
            let arguments = req
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let action = canonicalize_mcp_tool_call_full(
                tool_name,
                &arguments,
                &state.workspace,
                &state.safe_commands,
                &state.tool_capabilities,
            );
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    eval_and_log(channel, action, &mut rt.kernel, &mut rt.audit)
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "evalAction" => {
            let sid = req_session.unwrap_or(DEFAULT_SESSION_ID).to_string();
            let action_val = req.get("action").cloned().unwrap_or(Value::Null);
            let action: CanonicalAction = match serde_json::from_value(action_val) {
                Ok(a) => a,
                Err(e) => CanonicalAction::Unknown {
                    tool_name: format!("malformed_action:{e}"),
                },
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    eval_and_log(channel, action, &mut rt.kernel, &mut rt.audit)
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "grantApproval" => {
            let Some(tag) = req.get("tag").and_then(|v| v.as_str()) else {
                return (json!({"ok": false, "error": "missing 'tag'"}), false);
            };
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.grant_approval(tag) {
                        Ok(mut resp) => {
                            let _ = rt.audit.append(
                                "host",
                                "grantApproval",
                                None,
                                Some(tag.to_string()),
                                None,
                                None,
                            );
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "recordTestPass" => {
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.record_test_pass() {
                        Ok(mut resp) => {
                            let _ = rt.audit.append(
                                "host",
                                "recordTestPass",
                                None,
                                None,
                                None,
                                None,
                            );
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "setPhase" => {
            let Some(phase) = req.get("phase").and_then(|v| v.as_str()) else {
                return (json!({"ok": false, "error": "missing 'phase'"}), false);
            };
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.set_phase(phase) {
                        Ok(mut resp) => {
                            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = rt.audit.append_full(
                                    "host",
                                    "setPhase",
                                    None,
                                    None,
                                    Some(phase.to_string()),
                                    None,
                                    None,
                                    None,
                                    None,
                                    None,
                                );
                            }
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "lockScope" => {
            let mut scopes: Vec<Vec<String>> = Vec::new();
            if let Some(paths_arr) = req.get("paths").and_then(|v| v.as_array()) {
                for p_val in paths_arr {
                    let Some(raw) = p_val.as_str() else {
                        return (
                            json!({"ok": false, "error": "lockScope 'paths' entries must be strings"}),
                            false,
                        );
                    };
                    match canonicalize_path(Path::new(raw), &state.workspace) {
                        Ok(canon) => {
                            if !scopes.contains(&canon) {
                                scopes.push(canon);
                            }
                        }
                        Err(e) => {
                            return (
                                json!({"ok": false, "error": format!("invalid lockScope path '{raw}': {e}")}),
                                false,
                            );
                        }
                    }
                }
            } else if let Some(sc_val) = req.get("scopes") {
                match serde_json::from_value::<Vec<Vec<String>>>(sc_val.clone()) {
                    Ok(parsed) => scopes = parsed,
                    Err(e) => {
                        return (
                            json!({"ok": false, "error": format!("invalid lockScope 'scopes': {e}")}),
                            false,
                        );
                    }
                }
            } else {
                return (
                    json!({"ok": false, "error": "missing 'paths' or 'scopes' for lockScope"}),
                    false,
                );
            }

            if scopes.is_empty() {
                return (
                    json!({"ok": false, "error": "lockScope requires at least one path; use unlockScope to clear"}),
                    false,
                );
            }

            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.lock_scope(&scopes) {
                        Ok(mut resp) => {
                            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = rt.audit.append_full(
                                    "host",
                                    "lockScope",
                                    None,
                                    None,
                                    None,
                                    Some(scopes),
                                    None,
                                    None,
                                    None,
                                    None,
                                );
                            }
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "unlockScope" => {
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.unlock_scope() {
                        Ok(mut resp) => {
                            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = rt.audit.append(
                                    "host",
                                    "unlockScope",
                                    None,
                                    None,
                                    None,
                                    None,
                                );
                            }
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "declassify" => {
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.declassify() {
                        Ok(mut resp) => {
                            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = rt.audit.append("host", "declassify", None, None, None, None);
                            }
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "resetWriteStreak" => {
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.reset_write_streak() {
                        Ok(mut resp) => {
                            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = rt.audit.append(
                                    "host",
                                    "resetWriteStreak",
                                    None,
                                    None,
                                    None,
                                    None,
                                );
                            }
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "extendBlastRadius" => {
            let Some(extra) = req.get("extra").and_then(|v| v.as_u64()) else {
                return (json!({"ok": false, "error": "missing integer 'extra'"}), false);
            };
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.extend_blast_radius(extra) {
                        Ok(mut resp) => {
                            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = rt.audit.append_full(
                                    "host",
                                    "extendBlastRadius",
                                    None,
                                    None,
                                    None,
                                    None,
                                    Some(extra),
                                    None,
                                    None,
                                    None,
                                );
                            }
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "recordMilestone" => {
            let Some(name) = req.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                return (json!({"ok": false, "error": "missing non-empty 'name' for recordMilestone"}), false);
            };
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    rt.used = true;
                    match rt.kernel.record_milestone(name) {
                        Ok(mut resp) => {
                            if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = rt.audit.append_full(
                                    "host",
                                    "recordMilestone",
                                    None,
                                    None,
                                    None,
                                    None,
                                    None,
                                    Some(name.to_string()),
                                    None,
                                    None,
                                );
                            }
                            attach_session_meta(&mut resp, &sid);
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "spawnSubsession" => {
            let parent_id = req
                .get("parentSession")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_SESSION_ID)
                .to_string();
            let Some(child_id) = req
                .get("childSession")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
            else {
                return (json!({"ok": false, "error": "missing 'childSession'"}), false);
            };
            if child_id == parent_id {
                return (
                    json!({"ok": false, "error": "childSession cannot equal parentSession"}),
                    false,
                );
            }

            let parent_status = match state.get_or_spawn_session(&parent_id) {
                Ok(prt) => match prt.kernel.status() {
                    Ok(st) => st,
                    Err(e) => return (json!({"ok": false, "error": e}), false),
                },
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };

            let parent_phase = parent_status["state"]["phase"]
                .as_str()
                .unwrap_or("unrestricted")
                .to_string();
            let parent_scopes: Vec<Vec<String>> =
                serde_json::from_value(parent_status["state"]["lockedScopes"].clone())
                    .unwrap_or_default();
            let parent_tainted = parent_status["state"]["secretTainted"]
                .as_bool()
                .unwrap_or(false);
            let parent_taint_sources: Vec<Vec<String>> =
                serde_json::from_value(parent_status["state"]["taintSources"].clone())
                    .unwrap_or_default();

            let mut requested_scopes: Vec<Vec<String>> = Vec::new();
            if let Some(arr) = req.get("paths").and_then(|v| v.as_array()) {
                for p_val in arr {
                    let Some(raw) = p_val.as_str() else {
                        return (json!({"ok": false, "error": "paths entries must be strings"}), false);
                    };
                    match canonicalize_path(Path::new(raw), &state.workspace) {
                        Ok(canon) => {
                            if !requested_scopes.contains(&canon) {
                                requested_scopes.push(canon);
                            }
                        }
                        Err(e) => {
                            return (
                                json!({"ok": false, "error": format!("invalid child scope '{raw}': {e}")}),
                                false,
                            );
                        }
                    }
                }
            }

            let effective_scopes = if requested_scopes.is_empty() {
                parent_scopes.clone()
            } else {
                if !scope_is_subset(&requested_scopes, &parent_scopes) {
                    return (
                        json!({
                            "ok": false,
                            "error": "Capability attenuation violated (theorem: subagent_scope_attenuation_sound): requested child lock_scope escapes parent's lockedScopes!"
                        }),
                        false,
                    );
                }
                requested_scopes
            };

            match state.get_or_spawn_session(&child_id) {
                Ok(crt) => {
                    crt.parent_session = Some(parent_id.clone());
                    crt.used = true;
                    if parent_phase != "unrestricted" {
                        if let Ok(r) = crt.kernel.set_phase(&parent_phase) {
                            if r.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = crt.audit.append_full(
                                    "host",
                                    "setPhase",
                                    None,
                                    None,
                                    Some(parent_phase.clone()),
                                    None,
                                    None,
                                    None,
                                    None,
                                    None,
                                );
                            }
                        }
                    }
                    if !effective_scopes.is_empty() {
                        if let Ok(r) = crt.kernel.lock_scope(&effective_scopes) {
                            if r.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                let _ = crt.audit.append_full(
                                    "host",
                                    "lockScope",
                                    None,
                                    None,
                                    None,
                                    Some(effective_scopes.clone()),
                                    None,
                                    None,
                                    None,
                                    None,
                                );
                            }
                        }
                    }
                    if parent_tainted {
                        if let Some(src) = parent_taint_sources.first() {
                            let taint_act = CanonicalAction::FsRead { path: src.clone() };
                            let _ = eval_and_log("inherit", taint_act, &mut crt.kernel, &mut crt.audit);
                        }
                    }
                    let st = crt.kernel.status().unwrap_or_else(|_| json!({}));
                    (
                        json!({
                            "ok": true,
                            "cmd": "spawnSubsession",
                            "parentSession": parent_id,
                            "childSession": child_id,
                            "inheritedPhase": parent_phase,
                            "inheritedTaint": parent_tainted,
                            "lockedScopes": effective_scopes,
                            "state": st.get("state").cloned().unwrap_or(Value::Null),
                        }),
                        false,
                    )
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "status" => {
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            let ws_str = state.workspace.display().to_string();
            let pol_src = state.policy_source.clone();
            let sock_str = state.socket_path.display().to_string();
            let safe_cmds = state.safe_commands.clone();
            let sess_count = state.sessions.len();
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => {
                    let audit_str = rt.audit_path.display().to_string();
                    match rt.kernel.status() {
                        Ok(mut resp) => {
                            if let Some(obj) = resp.as_object_mut() {
                                obj.insert("sessionId".to_string(), json!(sid));
                                obj.insert("activeSessionCount".to_string(), json!(sess_count));
                                obj.insert("workspace".to_string(), json!(ws_str));
                                obj.insert("policySource".to_string(), json!(pol_src));
                                obj.insert("safeCommands".to_string(), json!(safe_cmds));
                                obj.insert("socketPath".to_string(), json!(sock_str));
                                obj.insert("auditLog".to_string(), json!(audit_str));
                            }
                            (resp, false)
                        }
                        Err(e) => (json!({"ok": false, "error": e}), false),
                    }
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "reset" => {
            let clear_audit = req
                .get("clearAudit")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let sid = match state.resolve_operator_session_id(req_session) {
                Ok(s) => s,
                Err(e) => return (json!({"ok": false, "error": e}), false),
            };
            match state.get_or_spawn_session(&sid) {
                Ok(rt) => match rt.kernel.reset() {
                    Ok(mut resp) => {
                        if clear_audit {
                            let _ = rt.audit.reset_file();
                        } else {
                            let _ = rt.audit.append("host", "reset", None, None, None, None);
                        }
                        attach_session_meta(&mut resp, &sid);
                        (resp, false)
                    }
                    Err(e) => (json!({"ok": false, "error": e}), false),
                },
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "shutdown" => (
            json!({"ok": true, "cmd": "shutdown", "message": "Fence daemon shutting down."}),
            true,
        ),

        other => (
            json!({"ok": false, "error": format!("unknown daemon cmd '{other}'")}),
            false,
        ),
    }
}

fn attach_session_meta(resp: &mut Value, sid: &str) {
    if let Some(obj) = resp.as_object_mut() {
        obj.insert("sessionId".to_string(), json!(sid));
    }
}

fn eval_and_log(
    channel: &str,
    action: CanonicalAction,
    kernel: &mut KernelClient,
    audit: &mut AuditLogWriter,
) -> (Value, bool) {
    match kernel.evaluate(&action) {
        Ok(eval) => {
            let theorem = eval.violation.as_ref().map(|v| v.theorem.clone());
            let _ = audit.append(
                channel,
                "eval",
                Some(action),
                None,
                Some(eval.decision.clone()),
                theorem,
            );
            match serde_json::to_value(&eval) {
                Ok(v) => (v, false),
                Err(e) => (json!({"ok": false, "error": e.to_string()}), false),
            }
        }
        Err(e) => (json!({"ok": false, "error": e}), false),
    }
}

fn send_json_line(writer: &mut UnixStream, v: &Value) -> Result<(), String> {
    let mut s = serde_json::to_string(v).map_err(|e| e.to_string())?;
    s.push('\n');
    writer.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

/// Client for communicating with the workspace's local Unix-socket Fence Daemon.
pub struct FenceClient {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    session_id: Option<String>,
}

impl FenceClient {
    pub fn connect(socket_path: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(socket_path).map_err(|e| {
            format!(
                "failed to connect to LeanAgentGuard daemon at '{}': {e}",
                socket_path.display()
            )
        })?;
        let cloned = stream
            .try_clone()
            .map_err(|e| format!("failed cloning unix stream: {e}"))?;
        Ok(Self {
            stream,
            reader: BufReader::new(cloned),
            session_id: None,
        })
    }

    pub fn with_session(mut self, session_id: Option<String>) -> Self {
        self.session_id = session_id.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn set_session(&mut self, session_id: Option<String>) {
        self.session_id = session_id.filter(|s| !s.trim().is_empty());
    }

    /// Connect to an already-running Fence Daemon, or automatically launch a detached background
    /// daemon for this workspace and wait up to 3 seconds for it to become ready.
    pub fn connect_or_autostart(
        workspace: &Path,
        kernel_bin: &Path,
        agents_md: Option<&Path>,
        plugins: &[String],
        socket_path: &Path,
        audit_path: &Path,
    ) -> Result<Self, String> {
        if let Ok(client) = Self::connect(socket_path) {
            return Ok(client);
        }

        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot locate current executable for daemon autostart: {e}"))?;
        let mut cmd = Command::new(exe);
        cmd.arg("daemon")
            .arg("serve")
            .arg("--workspace")
            .arg(workspace)
            .arg("--kernel")
            .arg(kernel_bin)
            .arg("--socket")
            .arg(socket_path)
            .arg("--audit-log")
            .arg(audit_path);

        if let Some(md) = agents_md {
            cmd.arg("--agents-md").arg(md);
        }
        for p in plugins {
            cmd.arg("--plugin").arg(p);
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to autostart LeanAgentGuard fence daemon: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(client) = Self::connect(socket_path) {
                return Ok(client);
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        Err(format!(
            "timed out waiting for LeanAgentGuard fence daemon at '{}'",
            socket_path.display()
        ))
    }

    pub fn eval_tool(
        &mut self,
        channel: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<EvalResponse, String> {
        let resp = self.send_with_session(json!({
            "cmd": "evalTool",
            "channel": channel,
            "toolName": tool_name,
            "arguments": arguments,
        }))?;
        serde_json::from_value(resp)
            .map_err(|e| format!("failed decoding daemon evalTool response: {e}"))
    }

    pub fn grant_approval(&mut self, tag: &str) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "grantApproval",
            "tag": tag,
        }))
    }

    pub fn record_test_pass(&mut self) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "recordTestPass",
        }))
    }

    pub fn set_phase(&mut self, phase: &str) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "setPhase",
            "phase": phase,
        }))
    }

    pub fn lock_scope(&mut self, paths: &[String]) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "lockScope",
            "paths": paths,
        }))
    }

    pub fn unlock_scope(&mut self) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "unlockScope",
        }))
    }

    pub fn declassify(&mut self) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "declassify",
        }))
    }

    pub fn reset_write_streak(&mut self) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "resetWriteStreak",
        }))
    }

    pub fn extend_blast_radius(&mut self, extra: u64) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "extendBlastRadius",
            "extra": extra,
        }))
    }

    pub fn record_milestone(&mut self, name: &str) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "recordMilestone",
            "name": name,
        }))
    }

    pub fn spawn_subsession(
        &mut self,
        parent: &str,
        child: &str,
        paths: &[String],
    ) -> Result<Value, String> {
        self.send_raw(&json!({
            "cmd": "spawnSubsession",
            "parentSession": parent,
            "childSession": child,
            "paths": paths,
        }))
    }

    pub fn status(&mut self) -> Result<Value, String> {
        self.send_with_session(json!({ "cmd": "status" }))
    }

    pub fn list_sessions(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "listSessions" }))
    }

    pub fn reset(&mut self, clear_audit: bool) -> Result<Value, String> {
        self.send_with_session(json!({
            "cmd": "reset",
            "clearAudit": clear_audit,
        }))
    }

    pub fn shutdown(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "shutdown" }))
    }

    fn send_with_session(&mut self, mut req: Value) -> Result<Value, String> {
        if let Some(ref sid) = self.session_id {
            if let Some(obj) = req.as_object_mut() {
                obj.insert("sessionId".to_string(), json!(sid));
            }
        }
        self.send_raw(&req)
    }

    fn send_raw(&mut self, req: &Value) -> Result<Value, String> {
        send_json_line(&mut self.stream, req)?;
        let mut resp_line = String::new();
        let n = self
            .reader
            .read_line(&mut resp_line)
            .map_err(|e| format!("failed reading daemon response: {e}"))?;
        if n == 0 {
            return Err("LeanAgentGuard daemon closed connection unexpectedly".to_string());
        }
        serde_json::from_str(&resp_line)
            .map_err(|e| format!("invalid JSON from daemon '{resp_line}': {e}"))
    }
}
