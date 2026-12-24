use crate::agents_md::{load_policy_for_workspace, CompiledAgentsPolicy};
use crate::audit::{compute_entry_hash, sha256_hex, AuditEntry, AuditLogWriter, GENESIS_HASH};
use crate::canonicalizer::{
    canonicalize_mcp_tool_call_full, canonicalize_path, CanonicalAction,
};
use crate::safe_exec::{match_verified_test_command, STANDARD_TEST_RUNNERS};
use crate::daemon::{
    audit_path_for_session, default_audit_path, runtime_base_dir, workspace_id, DEFAULT_SESSION_ID,
};
use crate::kernel_client::{EvalResponse, KernelClient};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

// POSIX `flock` constants (identical on macOS/BSD and Linux). Zero extra Cargo dependencies.
const LOCK_EX: i32 = 2;
const LOCK_UN: i32 = 8;

unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

pub(crate) struct FlockGuard {
    file: File,
}

impl FlockGuard {
    pub(crate) fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            ensure_private_dir(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(lock_path)
            .map_err(|e| format!("failed opening lock file '{}': {e}", lock_path.display()))?;
        let _ = std::fs::set_permissions(lock_path, std::fs::Permissions::from_mode(0o600));

        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { flock(fd, LOCK_EX) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(format!(
                "failed acquiring exclusive flock on '{}': {err}",
                lock_path.display()
            ));
        }
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            let _ = flock(fd, LOCK_UN);
        }
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    if !path.as_os_str().is_empty() {
        std::fs::create_dir_all(path)
            .map_err(|e| format!("failed to create directory '{}': {e}", path.display()))?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Lossless, crash-safe persisted session snapshot synchronized across hooks, MCP proxies, and CLI
/// via POSIX `flock` + atomic temp-file rename. Zero background daemon process required.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionSnapshot {
    version: u32,
    session_id: String,
    parent_session: Option<String>,
    used: bool,
    policy_hash: String,
    audit_path: String,
    audit_seq: u64,
    audit_hash: String,
    runtime: Value,
    state: Value,
    #[serde(default)]
    active_atomic_plugins: Vec<String>,
}

struct WarmKernel {
    policy_hash: String,
    client: KernelClient,
}

/// Zero-Daemon, `flock`-synchronized runtime fence store.
///
/// - **Zero background daemon processes / 0 MB idle RAM**: every hook and CLI invocation acquires
///   the workspace `flock`, restores the Lean 4 microkernel state in O(1) from the atomic snapshot
///   (self-healing by replaying the SHA-256 audit log if missing or out-of-sync), runs the Lean 4
///   microkernel transition, appends the hash-chained audit entry, atomically renames the snapshot,
///   and exits immediately.
/// - **Zero deadlock**: concurrent Claude/Cursor hooks, long-lived MCP proxies, and operator CLI
///   commands share the exact same `flock` and only hold it for ~1–5 ms per decision.
/// - **Live `AGENTS.md` reload**: recomputes `policy_hash` on every locked operation so policy edits
///   take effect immediately without restarting any daemon.
pub struct FenceStore {
    workspace: PathBuf,
    kernel_bin: PathBuf,
    agents_md: Option<PathBuf>,
    cli_plugins: Vec<String>,
    base_audit_path: PathBuf,
    state_dir: PathBuf,
    state_prefix: String,
    lock_path: PathBuf,
    session_id: Option<String>,
    observe_override: bool,
    warm_kernel: Option<WarmKernel>,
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

fn resolve_state_layout(
    workspace: &Path,
    base_audit_path: &Path,
) -> Result<(PathBuf, String, PathBuf), String> {
    let default_audit = default_audit_path(workspace)?;
    if base_audit_path == default_audit {
        let ws_id = workspace_id(workspace)?;
        let dir = runtime_base_dir().join("state");
        let lock = dir.join(format!("{ws_id}.lock"));
        Ok((dir, ws_id, lock))
    } else {
        // Isolated custom audit path (e.g., tests/demos/CI): store lock & snapshots right next to it.
        let dir = base_audit_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let stem = base_audit_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("audit")
            .to_string();
        let lock = dir.join(format!("{stem}.lock"));
        Ok((dir, stem, lock))
    }
}

impl FenceStore {
    pub fn open(
        workspace: &Path,
        kernel_bin: &Path,
        agents_md: Option<&Path>,
        cli_plugins: &[String],
        base_audit_path: &Path,
    ) -> Result<Self, String> {
        let (state_dir, state_prefix, lock_path) =
            resolve_state_layout(workspace, base_audit_path)?;
        Ok(Self {
            workspace: workspace.to_path_buf(),
            kernel_bin: kernel_bin.to_path_buf(),
            agents_md: agents_md.map(Path::to_path_buf),
            cli_plugins: cli_plugins.to_vec(),
            base_audit_path: base_audit_path.to_path_buf(),
            state_dir,
            state_prefix,
            lock_path,
            session_id: None,
            observe_override: false,
            warm_kernel: None,
        })
    }

    pub fn with_session(mut self, session_id: Option<String>) -> Self {
        self.session_id = session_id.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_observe(mut self, observe: bool) -> Self {
        self.observe_override = observe;
        self
    }

    pub fn set_session(&mut self, session_id: Option<String>) {
        self.session_id = session_id.filter(|s| !s.trim().is_empty());
    }

    pub fn is_observe_mode(&self) -> bool {
        if self.observe_override {
            return true;
        }
        self.load_compiled()
            .map(|(c, _, _)| c.enforce_mode == "observe")
            .unwrap_or(false)
    }

    pub fn list_session_audit_paths(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        if let Ok(_lock) = FlockGuard::acquire(&self.lock_path) {
            for snap in self.list_all_snapshots_locked() {
                out.push((snap.session_id, PathBuf::from(snap.audit_path)));
            }
        }
        if !out.iter().any(|(sid, _)| sid == DEFAULT_SESSION_ID) {
            out.push((DEFAULT_SESSION_ID.to_string(), self.base_audit_path.clone()));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Used by trusted `PostToolUse` hook: if `cmd` matches a verified test command (`test_commands:`
    /// or a standard test runner in `safe_commands:`), records `HostEvent.recordTestPass` atomically.
    pub fn record_test_pass_if_verified_cmd(
        &mut self,
        cmd: &str,
        eval_cwd: Option<&Path>,
    ) -> Result<Option<(String, Value)>, String> {
        let base_dir = eval_cwd.unwrap_or(&self.workspace);
        let compiled = load_policy_for_workspace(&self.workspace, self.agents_md.as_deref())?;
        // In Pure Protocol Mode (no legacy ```agent-guard block defining explicit test_commands),
        // recognize the audited standard test runners (still blocking pipes, chaining, --no-run, etc.).
        let default_runners: Vec<String> =
            if compiled.block_count == 0 && compiled.test_commands.is_empty() && compiled.safe_commands.is_empty() {
                STANDARD_TEST_RUNNERS.iter().map(|s| (*s).to_string()).collect()
            } else {
                Vec::new()
            };
        let eff_test_cmds = if compiled.test_commands.is_empty() && !default_runners.is_empty() {
            &default_runners
        } else {
            &compiled.test_commands
        };
        let Some(matched) = match_verified_test_command(
            cmd,
            base_dir,
            eff_test_cmds,
            &compiled.safe_commands,
        ) else {
            return Ok(None);
        };
        let resp = self.record_test_pass()?;
        Ok(Some((matched, resp)))
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    fn state_path_for_session(&self, sid: &str) -> PathBuf {
        if sid.is_empty() || sid == DEFAULT_SESSION_ID {
            self.state_dir.join(format!("{}.state.json", self.state_prefix))
        } else {
            let h = &sha256_hex(sid.as_bytes())[..12];
            self.state_dir
                .join(format!("{}-s-{h}.state.json", self.state_prefix))
        }
    }

    fn audit_path_for(&self, sid: &str) -> PathBuf {
        audit_path_for_session(&self.base_audit_path, sid)
    }

    fn load_compiled(&self) -> Result<(CompiledAgentsPolicy, Vec<String>, String), String> {
        let compiled = load_policy_for_workspace(&self.workspace, self.agents_md.as_deref())?;
        let mut plugins = compiled.plugins.clone();
        for p in &self.cli_plugins {
            if !plugins.contains(p) {
                plugins.push(p.clone());
            }
        }
        let pol_json = serde_json::to_string(&compiled.policy).map_err(|e| e.to_string())?;
        let hash_input = format!("{}|{}", pol_json, plugins.join(","));
        let policy_hash = sha256_hex(hash_input.as_bytes());
        Ok((compiled, plugins, policy_hash))
    }

    /// Ensures `self.warm_kernel` holds a Lean 4 kernel initialized with `compiled` & `plugins`.
    fn ensure_kernel(
        &mut self,
        compiled: &CompiledAgentsPolicy,
        plugins: &[String],
        policy_hash: &str,
        initial_resume: Option<&Value>,
    ) -> Result<&mut KernelClient, String> {
        let needs_spawn = match &self.warm_kernel {
            Some(wk) => wk.policy_hash != policy_hash,
            None => true,
        };
        if needs_spawn {
            let (client, _) = KernelClient::spawn_with_resume(
                &self.kernel_bin,
                &compiled.policy,
                plugins,
                initial_resume,
                true,
            )?;
            self.warm_kernel = Some(WarmKernel {
                policy_hash: policy_hash.to_string(),
                client,
            });
        } else if let Some(rt) = initial_resume {
            if let Some(ref mut wk) = self.warm_kernel {
                wk.client.restore_runtime(rt)?;
            }
        }
        Ok(&mut self
            .warm_kernel
            .as_mut()
            .expect("warm_kernel populated above")
            .client)
    }

    fn read_snapshot(&self, sid: &str) -> Option<SessionSnapshot> {
        let p = self.state_path_for_session(sid);
        let raw = std::fs::read_to_string(p).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn write_snapshot_atomic(&self, snap: &SessionSnapshot) -> Result<(), String> {
        ensure_private_dir(&self.state_dir)?;
        let target = self.state_path_for_session(&snap.session_id);
        let tmp = self.state_dir.join(format!(
            ".{}.{}.tmp",
            target
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("state"),
            std::process::id()
        ));
        let bytes = serde_json::to_vec(snap).map_err(|e| e.to_string())?;
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .map_err(|e| format!("failed creating temp state '{}': {e}", tmp.display()))?;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            f.write_all(&bytes)
                .map_err(|e| format!("failed writing temp state: {e}"))?;
            f.sync_data()
                .map_err(|e| format!("failed syncing temp state: {e}"))?;
        }
        std::fs::rename(&tmp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!(
                "failed atomically renaming '{}' -> '{}': {e}",
                tmp.display(),
                target.display()
            )
        })
    }

    fn list_all_snapshots_locked(&self) -> Vec<SessionSnapshot> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.state_dir) else {
            return out;
        };
        let default_name = format!("{}.state.json", self.state_prefix);
        let named_prefix = format!("{}-s-", self.state_prefix);
        for ent in entries.flatten() {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if name == default_name || (name.starts_with(&named_prefix) && name.ends_with(".state.json")) {
                if let Ok(raw) = std::fs::read_to_string(ent.path()) {
                    if let Ok(snap) = serde_json::from_str::<SessionSnapshot>(&raw) {
                        out.push(snap);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        out
    }

    fn resolve_operator_session_id_locked(&self) -> Result<String, String> {
        if let Some(s) = self
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(s.to_string());
        }
        let snaps = self.list_all_snapshots_locked();
        let default_used = snaps
            .iter()
            .any(|s| s.session_id == DEFAULT_SESSION_ID && s.used);
        if default_used {
            return Ok(DEFAULT_SESSION_ID.to_string());
        }
        let active_named: Vec<&str> = snaps
            .iter()
            .filter(|s| s.session_id != DEFAULT_SESSION_ID && s.used)
            .map(|s| s.session_id.as_str())
            .collect();
        match active_named.as_slice() {
            [] => Ok(DEFAULT_SESSION_ID.to_string()),
            [sole] => Ok((*sole).to_string()),
            many => Err(format!(
                "multiple active sessions detected ({:?}); specify '--session <ID>' (or inspect via 'agent-guard-proxy sessions')",
                many
            )),
        }
    }

    /// Loads or self-heals a session's Lean 4 state under the exclusive workspace `flock`.
    /// - Fast O(1) path: snapshot exists AND `(audit_seq, audit_hash)` matches `audit.jsonl` tail.
    /// - Self-heal path: `audit.jsonl` exists without a matching snapshot (e.g., crash between
    ///   audit append and snapshot rename) -> verifies SHA-256 chain & replays through Lean 4.
    /// - Policy-change path: if `AGENTS.md` was edited, attempts to preserve existing slices
    ///   (never clearing taint silently!) and fails closed if active plugins changed incompatibly.
    fn load_session_into_kernel(
        &mut self,
        sid: &str,
        compiled: &CompiledAgentsPolicy,
        plugins: &[String],
        policy_hash: &str,
    ) -> Result<(SessionSnapshot, AuditLogWriter), String> {
        let audit_path = self.audit_path_for(sid);
        let audit_writer = AuditLogWriter::open_or_create(&audit_path)?;
        let (tail_seq, tail_hash) = read_audit_tail(&audit_path)?;
        let existing_snap = self.read_snapshot(sid);

        // Case 1: Matching snapshot & audit log tail -> O(1) instant restore!
        if let Some(snap) = existing_snap.as_ref() {
            if snap.audit_seq == tail_seq && snap.audit_hash == tail_hash {
                if snap.policy_hash == policy_hash {
                    let kernel = self.ensure_kernel(
                        compiled,
                        plugins,
                        policy_hash,
                        Some(&snap.runtime),
                    )?;
                    let st_resp = kernel.status_with_runtime()?;
                    let mut refreshed = snap.clone();
                    refreshed.state = st_resp.get("state").cloned().unwrap_or(Value::Null);
                    refreshed.active_atomic_plugins = extract_string_vec(&st_resp, "activeAtomicPlugins");
                    return Ok((refreshed, audit_writer));
                } else if tail_seq == 0 {
                    // Policy changed before any actions ran: cleanly re-initialize.
                    self.warm_kernel = None;
                } else {
                    // Policy edited mid-session: attempt lossless slice preservation so taint/phase
                    // are NEVER silently wiped; fail closed if plugin slots changed incompatibly.
                    self.warm_kernel = None;
                    match self.ensure_kernel(compiled, plugins, policy_hash, Some(&snap.runtime)) {
                        Ok(kernel) => {
                            let st_resp = kernel.status_with_runtime()?;
                            let mut refreshed = snap.clone();
                            refreshed.policy_hash = policy_hash.to_string();
                            refreshed.state = st_resp.get("state").cloned().unwrap_or(Value::Null);
                            refreshed.runtime = st_resp.get("runtime").cloned().unwrap_or(snap.runtime.clone());
                            refreshed.active_atomic_plugins =
                                extract_string_vec(&st_resp, "activeAtomicPlugins");
                            return Ok((refreshed, audit_writer));
                        }
                        Err(e) => {
                            return Err(format!(
                                "AGENTS.md policy plugin structure changed mid-session ({e}). \
                                 Run 'agent-guard-proxy reset --clear-audit' to begin a clean session under the new contract."
                            ));
                        }
                    }
                }
            }
        }

        // Case 2: Audit log has entries, snapshot missing/stale -> self-heal via verified replay!
        if tail_seq > 0 {
            self.warm_kernel = None;
            let (mut kernel, _) = KernelClient::spawn_with_resume(
                &self.kernel_bin,
                &compiled.policy,
                plugins,
                None,
                true,
            )?;
            let (replayed_seq, replayed_hash) = replay_audit_log_into_kernel(&audit_path, &mut kernel)?;
            let st_resp = kernel.status_with_runtime()?;
            let runtime = st_resp
                .get("runtime")
                .cloned()
                .ok_or_else(|| "Lean 4 status missing runtime after self-heal replay".to_string())?;
            let state = st_resp.get("state").cloned().unwrap_or(Value::Null);
            let active_atomic_plugins = extract_string_vec(&st_resp, "activeAtomicPlugins");
            self.warm_kernel = Some(WarmKernel {
                policy_hash: policy_hash.to_string(),
                client: kernel,
            });
            let snap = SessionSnapshot {
                version: 1,
                session_id: sid.to_string(),
                parent_session: existing_snap.and_then(|s| s.parent_session),
                used: true,
                policy_hash: policy_hash.to_string(),
                audit_path: audit_path.display().to_string(),
                audit_seq: replayed_seq,
                audit_hash: replayed_hash,
                runtime,
                state,
                active_atomic_plugins,
            };
            self.write_snapshot_atomic(&snap)?;
            return Ok((snap, audit_writer));
        }

        // Case 3: Brand-new session (no audit entries yet)
        let (init_resp, runtime, state, active_atomic_plugins) = {
            let needs_spawn = match &self.warm_kernel {
                Some(wk) => wk.policy_hash != policy_hash,
                None => true,
            };
            if needs_spawn {
                let (client, resp) = KernelClient::spawn_with_resume(
                    &self.kernel_bin,
                    &compiled.policy,
                    plugins,
                    None,
                    true,
                )?;
                let rt = resp
                    .get("runtime")
                    .cloned()
                    .ok_or_else(|| "Lean 4 init missing runtime".to_string())?;
                let st = resp.get("state").cloned().unwrap_or(Value::Null);
                let active = extract_string_vec(&resp, "activeAtomicPlugins");
                self.warm_kernel = Some(WarmKernel {
                    policy_hash: policy_hash.to_string(),
                    client,
                });
                (resp, rt, st, active)
            } else {
                let kernel = &mut self.warm_kernel.as_mut().unwrap().client;
                let (resp, rt) = kernel.reset_with_runtime()?;
                let st = resp.get("state").cloned().unwrap_or(Value::Null);
                let active = extract_string_vec(&resp, "activeAtomicPlugins");
                (resp, rt, st, active)
            }
        };
        let _ = init_resp;

        let snap = SessionSnapshot {
            version: 1,
            session_id: sid.to_string(),
            parent_session: existing_snap.as_ref().and_then(|s| s.parent_session.clone()),
            used: existing_snap.map(|s| s.used).unwrap_or(false),
            policy_hash: policy_hash.to_string(),
            audit_path: audit_path.display().to_string(),
            audit_seq: 0,
            audit_hash: GENESIS_HASH.to_string(),
            runtime,
            state,
            active_atomic_plugins,
        };
        Ok((snap, audit_writer))
    }

    pub fn eval_tool(
        &mut self,
        channel: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<EvalResponse, String> {
        self.eval_tool_with_cwd(channel, tool_name, arguments, None)
    }

    pub fn eval_tool_with_cwd(
        &mut self,
        channel: &str,
        tool_name: &str,
        arguments: &Value,
        eval_cwd: Option<&Path>,
    ) -> Result<EvalResponse, String> {
        let _lock = FlockGuard::acquire(&self.lock_path)?;
        let (compiled, plugins, policy_hash) = self.load_compiled()?;
        let base_dir = eval_cwd.unwrap_or(&self.workspace);
        let action = canonicalize_mcp_tool_call_full(
            tool_name,
            arguments,
            base_dir,
            &compiled.safe_commands,
            &compiled.tool_capabilities,
        );
        self.eval_action_locked(channel, action, &compiled, &plugins, &policy_hash)
    }

    fn eval_action_locked(
        &mut self,
        channel: &str,
        action: CanonicalAction,
        compiled: &CompiledAgentsPolicy,
        plugins: &[String],
        policy_hash: &str,
    ) -> Result<EvalResponse, String> {
        let sid = self
            .session_id
            .clone()
            .unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        let (mut snap, mut audit) =
            self.load_session_into_kernel(&sid, compiled, plugins, policy_hash)?;

        let kernel = &mut self.warm_kernel.as_mut().unwrap().client;
        let (eval, next_runtime) = kernel.evaluate_with_runtime(&action)?;
        let is_observe = self.observe_override || compiled.enforce_mode == "observe";
        let audit_channel = if is_observe && eval.decision == "deny" {
            format!("{channel}:observe")
        } else {
            channel.to_string()
        };
        let theorem = eval.violation.as_ref().map(|v| v.theorem.clone());
        let violation_code = eval.violation.as_ref().map(|v| v.code.clone());
        let needed_approval = eval
            .violation
            .as_ref()
            .and_then(|v| v.needed_approval.clone());

        // Write audit entry BEFORE atomic state rename (crash-safe invariant!).
        let entry = audit.append_eval(
            &audit_channel,
            action,
            eval.decision.clone(),
            theorem,
            violation_code,
            needed_approval,
        )?;

        snap.used = true;
        snap.audit_seq = entry.seq;
        snap.audit_hash = entry.hash;
        snap.runtime = next_runtime;
        snap.state = serde_json::to_value(&eval.state).unwrap_or(Value::Null);
        self.write_snapshot_atomic(&snap)?;

        Ok(eval)
    }

    pub fn grant_approval(&mut self, tag: &str) -> Result<Value, String> {
        self.apply_host_event(
            json!({"kind": "grantApproval", "tag": tag}),
            "grantApproval",
            Some(tag.to_string()),
            None,
            None,
            None,
            None,
        )
    }

    pub fn record_test_pass(&mut self) -> Result<Value, String> {
        self.apply_host_event(
            json!({"kind": "recordTestPass"}),
            "recordTestPass",
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub fn set_phase(&mut self, phase: &str) -> Result<Value, String> {
        self.apply_host_event(
            json!({"kind": "setPhase", "phase": phase}),
            "setPhase",
            None,
            Some(phase.to_string()),
            None,
            None,
            None,
        )
    }

    pub fn lock_scope(&mut self, paths: &[String]) -> Result<Value, String> {
        if paths.is_empty() {
            return Ok(json!({
                "ok": false,
                "error": "lockScope requires at least one path; use unlockScope to clear"
            }));
        }
        let mut scopes: Vec<Vec<String>> = Vec::new();
        for raw in paths {
            match canonicalize_path(Path::new(raw), &self.workspace) {
                Ok(canon) => {
                    if !scopes.contains(&canon) {
                        scopes.push(canon);
                    }
                }
                Err(e) => {
                    return Ok(json!({
                        "ok": false,
                        "error": format!("invalid lockScope path '{raw}': {e}")
                    }));
                }
            }
        }
        self.apply_host_event(
            json!({"kind": "lockScope", "scopes": scopes}),
            "lockScope",
            None,
            None,
            Some(scopes),
            None,
            None,
        )
    }

    pub fn unlock_scope(&mut self) -> Result<Value, String> {
        self.apply_host_event(
            json!({"kind": "unlockScope"}),
            "unlockScope",
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub fn declassify(&mut self) -> Result<Value, String> {
        self.apply_host_event(
            json!({"kind": "declassify"}),
            "declassify",
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub fn reset_write_streak(&mut self) -> Result<Value, String> {
        self.apply_host_event(
            json!({"kind": "resetWriteStreak"}),
            "resetWriteStreak",
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub fn extend_blast_radius(&mut self, extra: u64) -> Result<Value, String> {
        self.apply_host_event(
            json!({"kind": "extendBlastRadius", "extra": extra}),
            "extendBlastRadius",
            None,
            None,
            None,
            Some(extra),
            None,
        )
    }

    pub fn record_milestone(&mut self, name: &str) -> Result<Value, String> {
        if name.trim().is_empty() {
            return Ok(json!({"ok": false, "error": "missing non-empty milestone name"}));
        }
        self.apply_host_event(
            json!({"kind": "recordMilestone", "name": name}),
            "recordMilestone",
            None,
            None,
            None,
            None,
            Some(name.to_string()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_host_event(
        &mut self,
        event: Value,
        audit_kind: &str,
        approval_tag: Option<String>,
        phase: Option<String>,
        scopes: Option<Vec<Vec<String>>>,
        extra_files: Option<u64>,
        milestone: Option<String>,
    ) -> Result<Value, String> {
        let _lock = FlockGuard::acquire(&self.lock_path)?;
        let (compiled, plugins, policy_hash) = self.load_compiled()?;
        let sid = match self.resolve_operator_session_id_locked() {
            Ok(s) => s,
            Err(e) => return Ok(json!({"ok": false, "error": e})),
        };
        let (mut snap, mut audit) =
            self.load_session_into_kernel(&sid, &compiled, &plugins, &policy_hash)?;

        let kernel = &mut self.warm_kernel.as_mut().unwrap().client;
        let (mut resp, next_runtime) = kernel.host_event_with_runtime(event)?;

        if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            let entry = audit.append_full(
                "host",
                audit_kind,
                None,
                approval_tag,
                phase,
                scopes,
                extra_files,
                milestone,
                None,
                None,
            )?;
            snap.used = true;
            snap.audit_seq = entry.seq;
            snap.audit_hash = entry.hash;
            snap.runtime = next_runtime;
            snap.state = resp.get("state").cloned().unwrap_or(Value::Null);
            self.write_snapshot_atomic(&snap)?;
        }

        if let Some(obj) = resp.as_object_mut() {
            obj.insert("sessionId".to_string(), json!(sid));
            obj.remove("runtime");
        }
        Ok(resp)
    }

    pub fn spawn_subsession(
        &mut self,
        parent: &str,
        child: &str,
        paths: &[String],
    ) -> Result<Value, String> {
        let parent_id = if parent.trim().is_empty() {
            DEFAULT_SESSION_ID.to_string()
        } else {
            parent.trim().to_string()
        };
        let child_id = child.trim().to_string();
        if child_id.is_empty() {
            return Ok(json!({"ok": false, "error": "missing 'childSession'"}));
        }
        if child_id == parent_id {
            return Ok(json!({"ok": false, "error": "childSession cannot equal parentSession"}));
        }

        let _lock = FlockGuard::acquire(&self.lock_path)?;
        let (compiled, plugins, policy_hash) = self.load_compiled()?;

        // 1. Inspect parent state under exclusive lock.
        let (parent_snap, _) =
            self.load_session_into_kernel(&parent_id, &compiled, &plugins, &policy_hash)?;
        let parent_phase = parent_snap.state["phase"]
            .as_str()
            .unwrap_or("unrestricted")
            .to_string();
        let parent_scopes: Vec<Vec<String>> =
            serde_json::from_value(parent_snap.state["lockedScopes"].clone()).unwrap_or_default();
        let parent_tainted = parent_snap.state["secretTainted"]
            .as_bool()
            .unwrap_or(false);
        let parent_taint_sources: Vec<Vec<String>> =
            serde_json::from_value(parent_snap.state["taintSources"].clone()).unwrap_or_default();

        // 2. Canonicalize requested child scopes & enforce Lean-proven capability attenuation.
        let mut requested_scopes: Vec<Vec<String>> = Vec::new();
        for raw in paths {
            match canonicalize_path(Path::new(raw), &self.workspace) {
                Ok(canon) => {
                    if !requested_scopes.contains(&canon) {
                        requested_scopes.push(canon);
                    }
                }
                Err(e) => {
                    return Ok(json!({
                        "ok": false,
                        "error": format!("invalid child scope '{raw}': {e}")
                    }));
                }
            }
        }

        let effective_scopes = if requested_scopes.is_empty() {
            parent_scopes.clone()
        } else {
            if !scope_is_subset(&requested_scopes, &parent_scopes) {
                return Ok(json!({
                    "ok": false,
                    "error": "Capability attenuation violated (theorem: subagent_scope_attenuation_sound): requested child lock_scope escapes parent's lockedScopes!"
                }));
            }
            requested_scopes
        };

        // 3. Materialize child session and log inherited phase/scope/taint for independent replay.
        let (mut child_snap, mut child_audit) =
            self.load_session_into_kernel(&child_id, &compiled, &plugins, &policy_hash)?;
        child_snap.parent_session = Some(parent_id.clone());
        child_snap.used = true;

        let kernel = &mut self.warm_kernel.as_mut().unwrap().client;

        if parent_phase != "unrestricted" {
            let (r, next_rt) = kernel
                .host_event_with_runtime(json!({"kind": "setPhase", "phase": parent_phase}))?;
            if r.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                let entry = child_audit.append_full(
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
                )?;
                child_snap.audit_seq = entry.seq;
                child_snap.audit_hash = entry.hash;
                child_snap.runtime = next_rt;
                child_snap.state = r.get("state").cloned().unwrap_or(child_snap.state);
            }
        }

        if !effective_scopes.is_empty() {
            let (r, next_rt) = kernel.host_event_with_runtime(
                json!({"kind": "lockScope", "scopes": effective_scopes}),
            )?;
            if r.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                let entry = child_audit.append_full(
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
                )?;
                child_snap.audit_seq = entry.seq;
                child_snap.audit_hash = entry.hash;
                child_snap.runtime = next_rt;
                child_snap.state = r.get("state").cloned().unwrap_or(child_snap.state);
            }
        }

        if parent_tainted {
            let (r, next_rt) = kernel.host_event_with_runtime(
                json!({"kind": "inheritTaint", "sources": parent_taint_sources}),
            )?;
            if r.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                return Err(format!(
                    "failed propagating parent secret taint to subsession '{child_id}' (fail-closed): {r}"
                ));
            }
            let entry = child_audit.append_full(
                "inherit",
                "inheritTaint",
                None,
                None,
                None,
                Some(parent_taint_sources.clone()),
                None,
                None,
                None,
                None,
            )?;
            child_snap.audit_seq = entry.seq;
            child_snap.audit_hash = entry.hash;
            child_snap.runtime = next_rt;
            child_snap.state = r.get("state").cloned().unwrap_or(child_snap.state);
        }

        self.write_snapshot_atomic(&child_snap)?;

        Ok(json!({
            "ok": true,
            "cmd": "spawnSubsession",
            "parentSession": parent_id,
            "childSession": child_id,
            "inheritedPhase": parent_phase,
            "inheritedTaint": parent_tainted,
            "lockedScopes": effective_scopes,
            "state": child_snap.state,
        }))
    }

    pub fn status(&mut self) -> Result<Value, String> {
        let _lock = FlockGuard::acquire(&self.lock_path)?;
        let (compiled, plugins, policy_hash) = self.load_compiled()?;
        let sid = match self.resolve_operator_session_id_locked() {
            Ok(s) => s,
            Err(e) => return Ok(json!({"ok": false, "error": e})),
        };
        let (snap, _) = self.load_session_into_kernel(&sid, &compiled, &plugins, &policy_hash)?;
        let all_snaps = self.list_all_snapshots_locked();
        let sess_count = all_snaps.len().max(1);

        Ok(json!({
            "ok": true,
            "cmd": "status",
            "mode": "zero-daemon (flock)",
            "enforceMode": if self.observe_override { "observe".to_string() } else { compiled.enforce_mode },
            "sessionId": sid,
            "activeSessionCount": sess_count,
            "workspace": self.workspace.display().to_string(),
            "policySource": compiled.source_file,
            "safeCommands": compiled.safe_commands,
            "testCommands": compiled.test_commands,
            "stateFile": self.state_path_for_session(&sid).display().to_string(),
            "lockFile": self.lock_path.display().to_string(),
            "auditLog": snap.audit_path,
            "activePlugins": plugins,
            "activeAtomicPlugins": snap.active_atomic_plugins,
            "state": snap.state,
        }))
    }

    pub fn list_sessions(&mut self) -> Result<Value, String> {
        let _lock = FlockGuard::acquire(&self.lock_path)?;
        let snaps = self.list_all_snapshots_locked();
        let list: Vec<Value> = snaps
            .into_iter()
            .map(|s| {
                json!({
                    "sessionId": s.session_id,
                    "parentSession": s.parent_session,
                    "used": s.used,
                    "auditLog": s.audit_path,
                    "state": s.state,
                })
            })
            .collect();
        Ok(json!({
            "ok": true,
            "cmd": "listSessions",
            "mode": "zero-daemon (flock)",
            "workspace": self.workspace.display().to_string(),
            "sessions": list,
        }))
    }

    pub fn reset(&mut self, clear_audit: bool) -> Result<Value, String> {
        let _lock = FlockGuard::acquire(&self.lock_path)?;
        let (compiled, plugins, policy_hash) = self.load_compiled()?;
        let sid = match self.resolve_operator_session_id_locked() {
            Ok(s) => s,
            Err(e) => return Ok(json!({"ok": false, "error": e})),
        };
        let (mut snap, mut audit) =
            self.load_session_into_kernel(&sid, &compiled, &plugins, &policy_hash)?;

        let kernel = &mut self.warm_kernel.as_mut().unwrap().client;
        let (mut resp, next_runtime) = kernel.reset_with_runtime()?;

        if clear_audit {
            audit.reset_file()?;
            snap.audit_seq = 0;
            snap.audit_hash = GENESIS_HASH.to_string();
        } else {
            let entry = audit.append("host", "reset", None, None, None, None)?;
            snap.audit_seq = entry.seq;
            snap.audit_hash = entry.hash;
        }

        snap.runtime = next_runtime;
        snap.state = resp.get("state").cloned().unwrap_or(Value::Null);
        snap.active_atomic_plugins = extract_string_vec(&resp, "activeAtomicPlugins");
        snap.policy_hash = policy_hash;
        self.write_snapshot_atomic(&snap)?;

        if let Some(obj) = resp.as_object_mut() {
            obj.insert("sessionId".to_string(), json!(sid));
            obj.remove("runtime");
        }
        Ok(resp)
    }
}

fn extract_string_vec(resp: &Value, field: &str) -> Vec<String> {
    resp.get(field)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn read_audit_tail(path: &Path) -> Result<(u64, String), String> {
    match crate::protocol::read_last_jsonl_entry(path)? {
        None => Ok((0, GENESIS_HASH.to_string())),
        Some(v) => {
            let entry: AuditEntry = serde_json::from_value(v)
                .map_err(|e| format!("corrupted audit tail in '{}': {e}", path.display()))?;
            Ok((entry.seq, entry.hash))
        }
    }
}

/// Verifies SHA-256 chain integrity and replays every audit log entry into a fresh Lean 4 kernel.
/// Used for automatic crash self-healing whenever `state.json` is missing or lags `audit.jsonl`.
fn replay_audit_log_into_kernel(
    audit_path: &Path,
    kernel: &mut KernelClient,
) -> Result<(u64, String), String> {
    let file = File::open(audit_path)
        .map_err(|e| format!("failed opening audit log '{}': {e}", audit_path.display()))?;
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_HASH.to_string();

    for (idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|e| format!("line {line_no}: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(trimmed)
            .map_err(|e| format!("line {line_no}: invalid audit JSON: {e}"))?;

        if entry.seq != expected_seq {
            return Err(format!(
                "audit tampering/gap detected during state recovery at line {line_no} (expected seq={expected_seq}, got {})",
                entry.seq
            ));
        }
        if entry.prev_hash != expected_prev {
            return Err(format!(
                "broken SHA-256 chain detected during state recovery at seq={}",
                entry.seq
            ));
        }
        let recomputed = compute_entry_hash(&entry)?;
        if recomputed != entry.hash {
            return Err(format!(
                "tampered audit entry detected during state recovery at seq={}",
                entry.seq
            ));
        }

        match entry.kind.as_str() {
            "eval" => {
                let act = entry.action.as_ref().ok_or_else(|| {
                    format!("line {line_no}: eval entry missing action")
                })?;
                let replay = kernel.evaluate(act)?;
                let logged_dec = entry.decision.as_deref().unwrap_or("");
                if replay.decision != logged_dec {
                    return Err(format!(
                        "audit replay mismatch at seq={}: logged='{logged_dec}', replayed='{}'",
                        entry.seq, replay.decision
                    ));
                }
            }
            "grantApproval" => {
                let tag = entry.approval_tag.as_deref().ok_or_else(|| {
                    format!("line {line_no}: grantApproval missing tag")
                })?;
                kernel.grant_approval(tag)?;
            }
            "recordTestPass" => {
                kernel.record_test_pass()?;
            }
            "setPhase" => {
                let ph = entry.phase.as_deref().ok_or_else(|| {
                    format!("line {line_no}: setPhase missing phase")
                })?;
                kernel.set_phase(ph)?;
            }
            "lockScope" => {
                let sc = entry.scopes.as_ref().ok_or_else(|| {
                    format!("line {line_no}: lockScope missing scopes")
                })?;
                kernel.lock_scope(sc)?;
            }
            "unlockScope" => {
                kernel.unlock_scope()?;
            }
            "declassify" => {
                kernel.declassify()?;
            }
            "resetWriteStreak" => {
                kernel.reset_write_streak()?;
            }
            "extendBlastRadius" => {
                let extra = entry.extra_files.ok_or_else(|| {
                    format!("line {line_no}: extendBlastRadius missing extraFiles")
                })?;
                kernel.extend_blast_radius(extra)?;
            }
            "recordMilestone" => {
                let name = entry.milestone.as_deref().ok_or_else(|| {
                    format!("line {line_no}: recordMilestone missing milestone")
                })?;
                kernel.record_milestone(name)?;
            }
            "inheritTaint" => {
                let srcs = entry.scopes.clone().unwrap_or_default();
                kernel.inherit_taint(&srcs)?;
            }
            "reset" => {
                kernel.reset()?;
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown audit kind '{other}' during state recovery"
                ));
            }
        }

        expected_prev = entry.hash;
        expected_seq += 1;
    }

    Ok((expected_seq - 1, expected_prev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn test_flock_serializes_concurrent_writers() {
        let dir = std::env::temp_dir().join(format!("ag-flock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock_path = Arc::new(dir.join("test.lock"));
        let counter_path = Arc::new(dir.join("counter.txt"));
        std::fs::write(&*counter_path, "0").unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let lp = Arc::clone(&lock_path);
            let cp = Arc::clone(&counter_path);
            handles.push(thread::spawn(move || {
                for _ in 0..25 {
                    let _g = FlockGuard::acquire(&lp).unwrap();
                    let cur: u64 = std::fs::read_to_string(&*cp).unwrap().trim().parse().unwrap();
                    std::fs::write(&*cp, format!("{}", cur + 1)).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_val: u64 = std::fs::read_to_string(&*counter_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(final_val, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
