use crate::canonicalizer::{CanonicalAction, PolicyConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardStateSummary {
    pub secret_tainted: bool,
    pub taint_sources: Vec<Vec<String>>,
    #[serde(default)]
    pub read_paths: Vec<Vec<String>>,
    pub approvals: Vec<String>,
    pub tests_passed: bool,
    pub step_count: u64,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub locked_scopes: Vec<Vec<String>>,
    #[serde(default)]
    pub modified_files: Vec<Vec<String>>,
    #[serde(default)]
    pub last_written_path: Option<Vec<String>>,
    #[serde(default)]
    pub consecutive_same_file_writes: u64,
    #[serde(default)]
    pub milestones: Vec<String>,
    #[serde(default)]
    pub action_quota_counts: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAuditFinding {
    pub severity: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ViolationInfo {
    pub code: String,
    pub theorem: String,
    pub message: String,
    pub needed_approval: Option<String>,
    pub repair_hint: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvalResponse {
    pub ok: bool,
    pub decision: String,
    pub violation: Option<ViolationInfo>,
    pub state: GuardStateSummary,
    pub audit_id: Option<u64>,
}

/// Persistent client communicating with the compiled Lean 4 native kernel binary over NDJSON stdio.
/// Because the Lean 4 kernel stays warm as a child process, each decision takes sub-millisecond time.
pub struct KernelClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    resolved_policy: Option<Value>,
}

impl KernelClient {
    /// Spawn the raw Lean 4 kernel daemon without initializing a session policy yet.
    pub fn spawn_raw(kernel_bin: &Path) -> Result<Self, String> {
        let mut child = Command::new(kernel_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                format!(
                    "failed to spawn Lean 4 kernel '{}': {e}",
                    kernel_bin.display()
                )
            })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "kernel stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "kernel stdout unavailable".to_string())?;

        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            resolved_policy: None,
        })
    }

    pub fn spawn(
        kernel_bin: &Path,
        policy: &PolicyConfig,
        plugins: &[String],
    ) -> Result<Self, String> {
        let (client, _) = Self::spawn_with_resume(kernel_bin, policy, plugins, None, false)?;
        Ok(client)
    }

    pub fn spawn_with_resume(
        kernel_bin: &Path,
        policy: &PolicyConfig,
        plugins: &[String],
        resume: Option<&Value>,
        include_runtime: bool,
    ) -> Result<(Self, Value), String> {
        let mut client = Self::spawn_raw(kernel_bin)?;
        let mut init_req = json!({
            "cmd": "init",
            "policy": policy,
            "plugins": plugins,
            "includeRuntime": include_runtime,
        });
        if let Some(rt) = resume {
            if let Some(obj) = init_req.as_object_mut() {
                obj.insert("resume".to_string(), rt.clone());
            }
        }
        let resp = client.send_raw(&init_req)?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("Lean 4 kernel init failed: {resp}"));
        }
        client.resolved_policy = resp.get("policy").cloned();
        Ok((client, resp))
    }

    pub fn restore_runtime(&mut self, runtime: &Value) -> Result<Value, String> {
        let resp = self.send_raw(&json!({
            "cmd": "restoreRuntime",
            "runtime": runtime,
            "includeRuntime": true,
        }))?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("Lean 4 kernel restoreRuntime failed: {resp}"));
        }
        Ok(resp)
    }

    pub fn resolved_policy(&self) -> Option<&Value> {
        self.resolved_policy.as_ref()
    }

    pub fn list_presets(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "listPresets" }))
    }

    pub fn list_plugins(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "listPlugins" }))
    }

    pub fn compile_policy(
        &mut self,
        policy: &PolicyConfig,
    ) -> Result<(bool, Option<Value>, Vec<PolicyAuditFinding>, Option<String>), String> {
        let resp = self.send_raw(&json!({
            "cmd": "compilePolicy",
            "policy": policy,
        }))?;
        let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let resolved = resp.get("policy").cloned();
        let findings_val = resp.get("findings").cloned().unwrap_or_else(|| json!([]));
        let findings: Vec<PolicyAuditFinding> = serde_json::from_value(findings_val)
            .map_err(|e| format!("failed to decode compilePolicy findings: {e}"))?;
        Ok((ok, resolved, findings, err))
    }

    pub fn evaluate(&mut self, action: &CanonicalAction) -> Result<EvalResponse, String> {
        let req = json!({
            "cmd": "eval",
            "action": action,
        });
        let resp = self.send_raw(&req)?;
        serde_json::from_value(resp)
            .map_err(|e| format!("failed to decode Lean 4 eval response: {e}"))
    }

    pub fn evaluate_with_runtime(
        &mut self,
        action: &CanonicalAction,
    ) -> Result<(EvalResponse, Value), String> {
        let req = json!({
            "cmd": "eval",
            "action": action,
            "includeRuntime": true,
        });
        let resp = self.send_raw(&req)?;
        let runtime = resp
            .get("runtime")
            .cloned()
            .ok_or_else(|| "Lean 4 eval response missing runtime snapshot".to_string())?;
        let eval: EvalResponse = serde_json::from_value(resp)
            .map_err(|e| format!("failed to decode Lean 4 eval response: {e}"))?;
        Ok((eval, runtime))
    }

    pub fn host_event_with_runtime(&mut self, event: Value) -> Result<(Value, Value), String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": event,
            "includeRuntime": true,
        });
        let resp = self.send_raw(&req)?;
        let runtime = resp.get("runtime").cloned().unwrap_or(Value::Null);
        Ok((resp, runtime))
    }

    pub fn grant_approval(&mut self, tag: &str) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "grantApproval",
                "tag": tag,
            }
        });
        self.send_raw(&req)
    }

    pub fn record_test_pass(&mut self) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "recordTestPass",
            }
        });
        self.send_raw(&req)
    }

    pub fn set_phase(&mut self, phase: &str) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "setPhase",
                "phase": phase,
            }
        });
        self.send_raw(&req)
    }

    pub fn lock_scope(&mut self, scopes: &[Vec<String>]) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "lockScope",
                "scopes": scopes,
            }
        });
        self.send_raw(&req)
    }

    pub fn unlock_scope(&mut self) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "unlockScope",
            }
        });
        self.send_raw(&req)
    }

    pub fn declassify(&mut self) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "declassify",
            }
        });
        self.send_raw(&req)
    }

    pub fn reset_write_streak(&mut self) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "resetWriteStreak",
            }
        });
        self.send_raw(&req)
    }

    pub fn extend_blast_radius(&mut self, extra: u64) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "extendBlastRadius",
                "extra": extra,
            }
        });
        self.send_raw(&req)
    }

    pub fn record_milestone(&mut self, name: &str) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "recordMilestone",
                "name": name,
            }
        });
        self.send_raw(&req)
    }

    pub fn inherit_taint(&mut self, sources: &[Vec<String>]) -> Result<Value, String> {
        let req = json!({
            "cmd": "hostEvent",
            "event": {
                "kind": "inheritTaint",
                "sources": sources,
            }
        });
        self.send_raw(&req)
    }

    pub fn status(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "status" }))
    }

    pub fn status_with_runtime(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "status", "includeRuntime": true }))
    }

    pub fn reset(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "reset" }))
    }

    pub fn reset_with_runtime(&mut self) -> Result<(Value, Value), String> {
        let resp = self.send_raw(&json!({ "cmd": "reset", "includeRuntime": true }))?;
        let runtime = resp
            .get("runtime")
            .cloned()
            .ok_or_else(|| "Lean 4 reset response missing runtime snapshot".to_string())?;
        Ok((resp, runtime))
    }

    /// Stateless generic protocol check (`AgentGuard/ProtocolCodec.lean`).
    /// Any kernel-side error is returned as `Err` so callers fail closed.
    pub fn protocol_check(
        &mut self,
        rules: &[Value],
        history: &[Value],
        pending_calls: &[Value],
        call: &Value,
    ) -> Result<Value, String> {
        let resp = self.send_raw(&json!({
            "cmd": "protocolCheck",
            "rules": rules,
            "history": history,
            "pendingCalls": pending_calls,
            "call": call,
        }))?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("Lean 4 protocolCheck failed (fail-closed): {resp}"));
        }
        Ok(resp)
    }

    pub fn protocol_audit(
        &mut self,
        presets: &[String],
        rules: &[Value],
    ) -> Result<Value, String> {
        self.send_raw(&json!({
            "cmd": "protocolAudit",
            "presets": presets,
            "rules": rules,
        }))
    }

    pub fn protocol_init_fast(
        &mut self,
        presets: &[String],
        rules: &[Value],
    ) -> Result<Value, String> {
        let resp = self.send_raw(&json!({
            "cmd": "protocolInitFast",
            "presets": presets,
            "rules": rules,
        }))?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("Lean 4 protocolInitFast failed (fail-closed): {resp}"));
        }
        Ok(resp)
    }

    pub fn protocol_eval_fast(
        &mut self,
        rules: &[Value],
        fast_state: &Value,
        pending_calls: &[Value],
        call: &Value,
    ) -> Result<Value, String> {
        let resp = self.send_raw(&json!({
            "cmd": "protocolEvalFast",
            "rules": rules,
            "fastState": fast_state,
            "pendingCalls": pending_calls,
            "call": call,
        }))?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("Lean 4 protocolEvalFast failed (fail-closed): {resp}"));
        }
        Ok(resp)
    }

    pub fn protocol_commit_fast(
        &mut self,
        rules: &[Value],
        fast_state: &Value,
        event: &Value,
    ) -> Result<Value, String> {
        let resp = self.send_raw(&json!({
            "cmd": "protocolCommitFast",
            "rules": rules,
            "fastState": fast_state,
            "event": event,
        }))?;
        if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("Lean 4 protocolCommitFast failed (fail-closed): {resp}"));
        }
        Ok(resp)
    }

    pub fn protocol_presets(&mut self) -> Result<Value, String> {
        self.send_raw(&json!({ "cmd": "protocolPresets" }))
    }

    fn send_raw(&mut self, req: &Value) -> Result<Value, String> {
        let mut line = serde_json::to_string(req)
            .map_err(|e| format!("failed to serialize kernel request: {e}"))?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("failed to write to Lean 4 kernel: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("failed to flush Lean 4 kernel stdin: {e}"))?;

        let mut resp_line = String::new();
        let n = self
            .stdout
            .read_line(&mut resp_line)
            .map_err(|e| format!("failed to read from Lean 4 kernel: {e}"))?;
        if n == 0 {
            return Err("Lean 4 kernel closed stdout unexpectedly (fail-closed)".to_string());
        }

        serde_json::from_str(&resp_line)
            .map_err(|e| format!("invalid JSON from Lean 4 kernel '{resp_line}': {e}"))
    }
}

impl Drop for KernelClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
