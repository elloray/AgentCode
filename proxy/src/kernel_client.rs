use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

/// Persistent client communicating with the compiled Lean 4 universal protocol kernel
/// (`AgentGuard/ProtocolCodec.lean`) over NDJSON stdio.
pub struct KernelClient {
    pub engine: crate::engine::Engine,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl KernelClient {
    pub fn spawn_raw(kernel_bin: &Path) -> Result<Self, String> {
        let image = crate::engine::Image::kernel(kernel_bin)?;
        let mut child = crate::daemon::tool_command(image.path())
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

        let engine = match image.bind(child.id()) {
            Ok(engine) => engine,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "kernel stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "kernel stdout unavailable".to_string())?;

        Ok(Self {
            engine,
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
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

    /// Re-evaluate the exact declaration on both dispatch and successful commit.
    pub fn contract_valid(
        &mut self,
        declaration: &Value,
        call: &Value,
        event: Option<&Value>,
    ) -> Result<bool, String> {
        let mut req = json!({"cmd":"protocolContract","declaration":declaration,"call":call});
        if let Some(event) = event {
            req["event"] = event.clone();
        }
        let response = self.send_raw(&req)?;
        if response["ok"] != true {
            return Err(format!("Lean contract check failed: {response}"));
        }
        response["valid"]
            .as_bool()
            .ok_or_else(|| "Missing contract verdict".to_owned())
    }

    pub fn confirm_page_open(&mut self, evidence: &Value) -> Result<(), String> {
        let response = self.send_raw(evidence)?;
        if response["ok"] != true || response["valid"] != true {
            return Err("Lean rejected the page ownership receipt".into());
        }
        Ok(())
    }

    pub fn protocol_audit(&mut self, presets: &[String], rules: &[Value]) -> Result<Value, String> {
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
            return Err(format!(
                "Lean 4 protocolInitFast failed (fail-closed): {resp}"
            ));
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
            return Err(format!(
                "Lean 4 protocolEvalFast failed (fail-closed): {resp}"
            ));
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
            return Err(format!(
                "Lean 4 protocolCommitFast failed (fail-closed): {resp}"
            ));
        }
        Ok(resp)
    }

    pub fn protocol_l1(&mut self, req: &Value) -> Result<Value, String> {
        if !matches!(
            req["cmd"].as_str(),
            Some(
                "protocolL1Live"
                    | "protocolL1"
                    | "protocolL1Session"
                    | "protocolL1Audit"
                    | "protocolL1Sealed"
            )
        ) {
            return Err("Invalid L1 request".into());
        }
        let resp = self.send_raw(req)?;
        if resp["ok"] != true || resp["schema"] != 1 {
            return Err(format!("Lean L1 refused the transition: {}", resp["error"]));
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

        crate::strict_json::parse(&resp_line)
            .map_err(|e| format!("invalid JSON from Lean 4 kernel '{resp_line}': {e}"))
    }
}

impl Drop for KernelClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
