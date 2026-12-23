use crate::agents_md::load_policy_for_workspace;
use crate::audit::{sha256_hex, AuditLogWriter};
use crate::canonicalizer::{canonicalize_mcp_tool_call, canonicalize_path, CanonicalAction};
use crate::kernel_client::{EvalResponse, KernelClient};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

/// Runs the authoritative local Unix-socket Runtime Fence Daemon for a workspace.
///
/// All channels — Claude Code / Cursor `PreToolUse` hooks, MCP stdio proxies, and operator CLI
/// (`approve`, `run-test`, `status`, `reset`) — connect here and share ONE warm Lean 4 kernel
/// and ONE cryptographically hash-chained audit trail.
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

    let mut kernel = KernelClient::spawn(kernel_bin, &compiled.policy, &plugins)?;
    let mut audit = AuditLogWriter::open_or_create(audit_path)?;

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed to bind Unix socket '{}': {e}", socket_path.display()))?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));

    eprintln!(
        "[LeanAgentGuard Daemon] Listening on {} | workspace={} | policy={} | audit={}",
        socket_path.display(),
        workspace.display(),
        compiled.source_file,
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

                    let (resp, should_stop) = handle_daemon_request(
                        &req,
                        workspace,
                        socket_path,
                        audit_path,
                        &compiled.source_file,
                        &mut kernel,
                        &mut audit,
                    );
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

fn handle_daemon_request(
    req: &Value,
    workspace: &Path,
    socket_path: &Path,
    audit_path: &Path,
    policy_source: &str,
    kernel: &mut KernelClient,
    audit: &mut AuditLogWriter,
) -> (Value, bool) {
    let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
    let channel = req
        .get("channel")
        .and_then(|v| v.as_str())
        .unwrap_or("client");

    match cmd {
        "ping" => (
            json!({
                "ok": true,
                "cmd": "ping",
                "workspace": workspace.display().to_string(),
                "socket": socket_path.display().to_string(),
                "auditLog": audit_path.display().to_string(),
            }),
            false,
        ),

        "evalTool" => {
            let tool_name = req
                .get("toolName")
                .and_then(|v| v.as_str())
                .unwrap_or("<missing>");
            let arguments = req
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let action = canonicalize_mcp_tool_call(tool_name, &arguments, workspace);
            eval_and_log(channel, action, kernel, audit)
        }

        "evalAction" => {
            let action_val = req.get("action").cloned().unwrap_or(Value::Null);
            let action: CanonicalAction = match serde_json::from_value(action_val) {
                Ok(a) => a,
                Err(e) => CanonicalAction::Unknown {
                    tool_name: format!("malformed_action:{e}"),
                },
            };
            eval_and_log(channel, action, kernel, audit)
        }

        "grantApproval" => {
            let Some(tag) = req.get("tag").and_then(|v| v.as_str()) else {
                return (json!({"ok": false, "error": "missing 'tag'"}), false);
            };
            match kernel.grant_approval(tag) {
                Ok(resp) => {
                    let _ = audit.append(
                        "host",
                        "grantApproval",
                        None,
                        Some(tag.to_string()),
                        None,
                        None,
                    );
                    (resp, false)
                }
                Err(e) => (json!({"ok": false, "error": e}), false),
            }
        }

        "recordTestPass" => match kernel.record_test_pass() {
            Ok(resp) => {
                let _ = audit.append("host", "recordTestPass", None, None, None, None);
                (resp, false)
            }
            Err(e) => (json!({"ok": false, "error": e}), false),
        },

        "status" => match kernel.status() {
            Ok(mut resp) => {
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert(
                        "workspace".to_string(),
                        json!(workspace.display().to_string()),
                    );
                    obj.insert("policySource".to_string(), json!(policy_source));
                    obj.insert(
                        "socketPath".to_string(),
                        json!(socket_path.display().to_string()),
                    );
                    obj.insert(
                        "auditLog".to_string(),
                        json!(audit_path.display().to_string()),
                    );
                }
                (resp, false)
            }
            Err(e) => (json!({"ok": false, "error": e}), false),
        },

        "reset" => {
            let clear_audit = req
                .get("clearAudit")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match kernel.reset() {
                Ok(resp) => {
                    if clear_audit {
                        let _ = audit.reset_file();
                    } else {
                        let _ = audit.append("host", "reset", None, None, None, None);
                    }
                    (resp, false)
                }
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
        })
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
        let resp = self.send_raw(&json!({
            "cmd": "evalTool",
            "channel": channel,
            "toolName": tool_name,
            "arguments": arguments,
        }))?;
        serde_json::from_value(resp)
            .map_err(|e| format!("failed decoding daemon evalTool response: {e}"))
    }

    pub fn grant_approval(&mut self, tag: &str) -> Result<Value, String> {
        self.send_raw(&json!({
            "cmd": "grantApproval",
            "tag": tag,
        }))
    }

    pub fn record_test_pass(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({
            "cmd": "recordTestPass",
        }))
    }

    pub fn status(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "status" }))
    }

    pub fn reset(&mut self, clear_audit: bool) -> Result<Value, String> {
        self.send_raw(&json!({
            "cmd": "reset",
            "clearAudit": clear_audit,
        }))
    }

    pub fn shutdown(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "shutdown" }))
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
