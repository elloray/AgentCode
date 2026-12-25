//! Pair the Codex exec event stream with project hooks. A plain PostToolUse
//! string is command output, never proof of an exit status. Only the process
//! reading the child's JSON events can supply an exit. Hooks can reserve and
//! consume a single receipt, not create completion events.
use crate::{audit, host_probe, protocol, safe_exec};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::{
    fs::DirBuilderExt,
    net::{UnixListener, UnixStream},
};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SOCKET: &str = "AGENT_GUARD_CODEX_SOCKET";
const TIMEOUT: Duration = Duration::from_secs(3);

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v[k].as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing Codex {k}"))
}

/// Release a final answer and turn completion only after a signed replay.
/// Progress stays live. Preserve native event order for JSON consumers.
pub(crate) struct Output {
    json: bool,
    final_lines: Vec<String>,
}
impl Output {
    pub fn new(json: bool) -> Self {
        Self {
            json,
            final_lines: Vec::new(),
        }
    }
    pub fn push(&mut self, line: String, event: &Value) -> Result<(), String> {
        let message = event["type"] == "item.completed" && event["item"]["type"] == "agent_message";
        let last = event["type"] == "turn.completed"
            || (message && event["item"]["phase"] != "commentary");
        let text = if self.json {
            line
        } else if message {
            event["item"]["text"]
                .as_str()
                .ok_or("Malformed Codex message")?
                .to_owned()
        } else {
            return Ok(());
        };
        if last || !self.final_lines.is_empty() {
            self.final_lines.push(text)
        } else {
            writeln!(std::io::stdout(), "{text}").map_err(err)?;
        }
        Ok(())
    }
    pub fn release(self) -> Result<(), String> {
        for line in self.final_lines {
            writeln!(std::io::stdout(), "{line}").map_err(err)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Stream {
    session: Option<String>,
    startup: Option<(String, usize)>,
    workspace: Option<PathBuf>,
    pending: HashMap<String, Pending>,
    seen: HashSet<String>,
    items: HashSet<String>,
    receipts: HashMap<String, Value>,
    edits: Vec<String>,
    complete: bool,
    stop_head: Option<String>,
    child: Option<std::process::Child>,
    blocked: Option<(Vec<String>, usize, usize)>,
    stalled: Option<String>,
}
struct Pending {
    command: String,
    item: Option<String>,
    exit: Option<i32>,
    bytes: Option<usize>,
    executed_tests: Option<u64>,
    inspection: Option<Value>,
}

fn command(item: &Value) -> Result<String, String> {
    let line = field(item, "command")?;
    // Only unwrap the host's shell/flag wrapper. Do not execute or re-join
    // arguments from a display string. Require exact agreement with the hook.
    let argv = safe_exec::split_safe_argv(line)?;
    if let [shell, flag, body] = argv.as_slice()
        && matches!(
            Path::new(shell).file_name().and_then(|s| s.to_str()),
            Some("zsh" | "bash" | "sh")
        )
        && matches!(flag.as_str(), "-lc" | "-c")
    {
        return Ok(body.clone());
    }
    Err("Unsupported command_execution shell wrapper".into())
}

impl Stream {
    fn event(&mut self, e: &Value) -> Result<(), String> {
        let kind = field(e, "type")?;
        if self.complete {
            return Err("Codex event after turn completion".into());
        }
        if self.stop_head.is_some()
            && matches!(kind, "item.started" | "item.completed")
            && matches!(
                e["item"]["type"].as_str(),
                Some("file_change" | "command_execution")
            )
        {
            return Err("Execution reported after the approved Stop".into());
        }
        match kind {
            "thread.started" => {
                if self.session.is_some() {
                    return Err("Codex switched threads".into());
                }
                self.session = Some(field(e, "thread_id")?.to_owned());
            }
            // The real CLI emits recoverable connection notices as error events
            // before a transport retry. It must still provide the original thread,
            // all receipts, an approved Stop and exactly one terminal turn.
            "error"
                if self.session.is_some()
                    && self.stop_head.is_none()
                    && e["message"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("Reconnecting...")) =>
            {
                eprintln!(
                    "[agents.lean] Codex is reconnecting. The existing reservations remain active."
                );
            }
            "turn.failed" | "error" => {
                return Err(format!(
                    "Codex {kind}: {}",
                    e.get("message").unwrap_or(&e["error"])
                ));
            }
            "turn.completed" => {
                if self.session.is_none() || !self.pending.is_empty() || self.stop_head.is_none() {
                    return Err("Turn finished before all host receipts arrived".into());
                }
                self.complete = true;
            }
            "item.completed" if e["item"]["type"] == "file_change" => {
                let item = &e["item"];
                if item["status"] == "completed" {
                    let changes = item["changes"]
                        .as_array()
                        .filter(|v| !v.is_empty())
                        .ok_or("Missing Codex file changes")?;
                    for change in changes {
                        self.edits.push(field(change, "path")?.to_owned());
                    }
                }
            }
            "item.started" | "item.completed"
                if matches!(
                    e["item"]["type"].as_str(),
                    Some("collab_tool_call" | "web_search" | "mcp_tool_call" | "image_generation")
                ) =>
            {
                return Err("codex-exec only accepts local, hooked coding actions. Run external tools through a governed MCP session.".into());
            }
            "item.started" | "item.completed" if e["item"]["type"] == "command_execution" => {
                let item = &e["item"];
                let id = field(item, "id")?;
                let cmd = command(item)?;
                let p = self
                    .pending
                    .values_mut()
                    .find(|p| p.command == cmd)
                    .ok_or("Codex reported a command without a matching approved PreToolUse")?;
                if kind == "item.started" {
                    if !self.items.insert(id.into())
                        || p.item.is_some()
                        || item["status"] != "in_progress"
                    {
                        return Err("Duplicate or unexpected Codex command start".into());
                    }
                    p.item = Some(id.to_owned());
                } else {
                    if p.item.as_deref() != Some(id) || p.exit.is_some() {
                        return Err("Mismatched or duplicate Codex completion".into());
                    }
                    let exit = item["exit_code"]
                        .as_i64()
                        .and_then(|x| i32::try_from(x).ok())
                        .ok_or("Missing terminal command exit code")?;
                    if !matches!(item["status"].as_str(), Some("completed" | "failed"))
                        || (exit == 0 && item["status"] != "completed")
                    {
                        return Err("Non-terminal or contradictory Codex exit".into());
                    }
                    let text = item["aggregated_output"]
                        .as_str()
                        .ok_or("Missing command output field")?;
                    p.bytes = Some(text.len());
                    if exit == 0
                        && let Some(ws) = &self.workspace
                    {
                        p.inspection = crate::read_group::evidence(&cmd, ws, text.as_bytes());
                    }
                    p.executed_tests = crate::test_evidence::Runner::command(&cmd)
                        .map(|runner| runner.count(text));
                    p.exit = Some(exit);
                }
            }
            _ => {}
        }
        Ok(())
    }

    // Compare the independent host transcript with the signed commits, not
    // just the final Stop. A skipped patch hook must not look like a no-op.
    fn reconcile(&self, workspace: &Path, entries: &[Value], head: &str) -> Result<(), String> {
        if entries.last().is_none_or(|e| e["hash"] != head) {
            return Err("Trace changed during Codex verification".into());
        }
        crate::read_group::reconcile(entries, true)?;
        let mut receipts = self.receipts.clone();
        let mut edits = Vec::new();
        for entry in entries.iter().filter(|e| e["kind"] == "commit") {
            match entry["channel"].as_str() {
                Some("hook") if crate::read_group::is_confirmation(entry) => (),
                Some("hook") => {
                    let r = &entry["codexExec"];
                    if receipts.remove(field(r, "codexItem")?).as_ref() != Some(r) {
                        return Err("Signed command absent from the supervised Codex turn".into());
                    }
                }
                Some("patch") if entry["event"]["ok"] == true => {
                    let call = &entry["event"]["call"];
                    edits.push(field(&call["args"], "path")?.to_owned());
                }
                Some("patch") => {}
                _ => return Err("Unexpected execution channel in supervised session".into()),
            }
        }
        let mut host_edits = self
            .edits
            .iter()
            .map(|name| crate::adapters::normalize_path_value(name, workspace, workspace))
            .collect::<Result<Vec<_>, _>>()?;
        edits.sort();
        host_edits.sort();
        if !receipts.is_empty() || host_edits != edits || self.items.len() != self.receipts.len() {
            return Err(
                "Codex operations do not match all signed command and patch receipts".into(),
            );
        }
        Ok(())
    }

    fn request(&mut self, v: &Value) -> Result<Option<Value>, String> {
        let session = field(v, "session")?;
        if v["phase"] == "context" {
            let event = field(v, "event")?;
            let n = v["bytes"].as_u64().ok_or("Missing context length")? as usize;
            if self.complete
                || self.stop_head.is_some()
                || self.session.as_deref().is_some_and(|sid| sid != session)
            {
                return Err("Inactive hook context".into());
            }
            match event {
                "SessionStart" if self.startup.is_none() => {
                    self.startup = Some((session.to_owned(), n))
                }
                "PreCompact" if self.session.is_some() => (),
                _ => return Err("Unexpected context callback".into()),
            }
            eprintln!("[agents.lean] Codex {event} additionalContext bytes={n}");
            return Ok(Some(json!({"recorded":true})));
        }
        if self.session.as_deref() != Some(session) || self.complete || self.stop_head.is_some() {
            return Err("Inactive Codex thread".into());
        }
        if self.stalled.is_some() {
            return Err("Codex task aborted without completion".into());
        }
        if v["phase"] == "stop-blocked" {
            let ids: Vec<String> = serde_json::from_value(v["violations"].clone()).map_err(err)?;
            if ids.is_empty() || !self.pending.is_empty() {
                return Err("Invalid blocked Stop".into());
            }
            let progress = (ids.clone(), self.receipts.len(), self.edits.len());
            if self.blocked.as_ref() == Some(&progress) {
                self.stalled = Some(format!(
                    "INCOMPLETE: repeated denied Stop with no new command or edit. Session {session}. Unmet rules: {}",
                    ids.join(", ")
                ));
                if let Some(child) = self.child.as_mut() {
                    let _ = child.kill();
                }
            }
            self.blocked = Some(progress);
            return Ok(Some(json!({"blocked":true})));
        }
        if v["phase"] == "stop" {
            let head = field(v, "chainHead")?;
            if !self.pending.is_empty()
                || head.len() != 64
                || !head.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return Err("Stop needs a valid head and all command receipts".into());
            }
            self.stop_head = Some(head.to_owned());
            return Ok(Some(json!({"chainHead":head})));
        }
        let id = field(v, "id")?;
        let cmd = field(v, "command")?;
        match field(v, "phase")? {
            "pre" => {
                if !self.seen.insert(id.into()) || self.pending.values().any(|p| p.command == cmd) {
                    return Err("Repeated command or call ID while a receipt is outstanding. Wait for the first command.".into());
                }
                self.pending.insert(
                    id.into(),
                    Pending {
                        command: cmd.into(),
                        item: None,
                        exit: None,
                        bytes: None,
                        executed_tests: None,
                        inspection: None,
                    },
                );
                Ok(Some(json!({"registered":true})))
            }
            "post" => {
                let p = self
                    .pending
                    .get(id)
                    .filter(|p| p.command == cmd)
                    .ok_or("No matching Codex command reservation")?;
                let Some(exit) = p.exit else { return Ok(None) };
                let item = p.item.as_ref().ok_or("Unknown Codex command")?;
                let mut receipt = json!({"exit_code":exit,"verifiedBy":"codex-exec","codexItem":item,"outputBytes":p.bytes,
                    "commandSha256":audit::sha256_hex(cmd.as_bytes())});
                if let Some(inspection) = &p.inspection {
                    receipt["inspection"] = inspection.clone();
                }
                if let Some(n) = p.executed_tests {
                    receipt["executedTests"] = json!(n);
                }
                self.receipts.insert(item.clone(), receipt.clone());
                self.pending.remove(id);
                Ok(Some(receipt))
            }
            _ => Err("Unknown hook phase".into()),
        }
    }
}

fn read_message(s: &UnixStream) -> Result<Value, String> {
    s.set_read_timeout(Some(TIMEOUT)).map_err(err)?;
    let mut line = String::new();
    BufReader::new(s.take(1024 * 1024))
        .read_line(&mut line)
        .map_err(err)?;
    if !line.ends_with('\n') {
        return Err("Missing or oversize Codex receipt".into());
    }
    crate::strict_json::parse(&line).map_err(err)
}

pub fn enabled() -> bool {
    std::env::var_os(SOCKET).is_some()
}

pub fn exchange(
    phase: &str,
    session: Option<&str>,
    id: Option<&str>,
    cmd: Option<&str>,
) -> Result<Option<Value>, String> {
    let Some(socket) = std::env::var_os(SOCKET) else {
        return Ok(None);
    };
    let reply = send_request(
        socket,
        json!({"phase":phase,"session":session,"id":id,"command":cmd}),
    )?;
    if phase == "pre" && reply["registered"] != true
        || phase == "post"
            && (reply["verifiedBy"] != "codex-exec"
                || reply["exit_code"].as_i64().is_none()
                || reply["commandSha256"] != audit::sha256_hex(cmd.unwrap_or_default().as_bytes()))
    {
        return Err("Invalid response from Codex supervisor".into());
    }
    Ok(Some(reply))
}

fn send_request(socket: std::ffi::OsString, req: Value) -> Result<Value, String> {
    let mut io = UnixStream::connect(socket).map_err(err)?;
    io.set_write_timeout(Some(TIMEOUT)).map_err(err)?;
    writeln!(io, "{req}").map_err(err)?;
    let reply = read_message(&io)?;
    if let Some(msg) = reply["error"].as_str() {
        return Err(msg.into());
    }
    Ok(reply)
}

pub fn record_context(session: Option<&str>, event: &str, output: &Value) -> Result<(), String> {
    let Some(socket) = std::env::var_os(SOCKET) else {
        return Ok(());
    };
    let text = output["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or_default();
    let reply = send_request(
        socket,
        json!({"phase":"context","event":event,"session":session,"bytes":text.len()}),
    )?;
    if reply["recorded"] != true {
        return Err("No context acknowledgement".into());
    }
    Ok(())
}

pub fn record_denied_stop(session: Option<&str>, ids: &[&str]) -> Result<(), String> {
    let socket = std::env::var_os(SOCKET).ok_or("Missing Codex supervisor")?;
    let reply = send_request(
        socket,
        json!({"phase":"stop-blocked","session":session,"violations":ids}),
    )?;
    if reply["blocked"] != true {
        return Err("Missing blocked Stop acknowledgement".into());
    }
    Ok(())
}

pub fn record_stop(session: Option<&str>, head: &str) -> Result<(), String> {
    let socket = std::env::var_os(SOCKET).ok_or("Missing Codex supervisor")?;
    let reply = send_request(
        socket,
        json!({"phase":"stop","session":session,"chainHead":head}),
    )?;
    if reply["chainHead"] != head {
        return Err("Supervisor did not acknowledge the Stop head".into());
    }
    Ok(())
}

fn answer(mut io: UnixStream, state: &Mutex<Stream>) {
    let result = (|| -> Result<Value, String> {
        let v = read_message(&io)?;
        let start = Instant::now();
        loop {
            if let Some(r) = state.lock().map_err(err)?.request(&v)? {
                return Ok(r);
            }
            if start.elapsed() > Duration::from_secs(2) {
                return Err("Missing terminal Codex command event".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    let r = result.unwrap_or_else(|e| json!({"error":e}));
    let _ = writeln!(io, "{r}");
}

pub(crate) struct Socket(pub(crate) PathBuf);
impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        if let Some(dir) = self.0.parent() {
            let _ = std::fs::remove_dir_all(dir.join("probe"));
            let _ = std::fs::remove_dir(dir);
        }
    }
}

pub(crate) fn local_socket() -> Result<(Socket, UnixListener, String), String> {
    let mut random = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(err)?;
    let dir = Path::new("/tmp").join(format!("agents-lean-{}", &audit::sha256_hex(&random)[..24]));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(err)?;
    let sock = Socket(dir.join("exec.sock"));
    let server = UnixListener::bind(&sock.0).map_err(err)?;
    Ok((sock, server, audit::sha256_hex(&random)))
}

fn listener(state: Arc<Mutex<Stream>>) -> Result<Socket, String> {
    let (sock, server, _) = local_socket()?;
    std::thread::spawn(move || {
        for io in server.incoming().flatten() {
            answer(io, &state)
        }
    });
    Ok(sock)
}

// Permit model/UI choices and trusted operator configuration. The workspace,
// hook trust, command sandbox and thread are not selectable by a model.
fn options(args: &[String]) -> Result<Vec<String>, String> {
    let mut it = args.iter().peekable();
    let mut probe = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json"
            | "--ephemeral"
            | "--ignore-user-config"
            | "--no-read-memories"
            | "--no-subagents"
            | "--skip-git-repo-check" => {}
            "--model" | "-m" | "--effort" | "--color" | "--verbosity" | "--service-tier" => {
                it.next()
                    .filter(|v| !v.starts_with('-') && !v.trim().is_empty())
                    .ok_or("Missing Codex option value")?;
            }
            "-s" | "--sandbox"
                if matches!(
                    it.next().map(String::as_str),
                    Some("workspace-write" | "read-only")
                ) => {}
            "--web-search" if it.next().is_some_and(|s| s == "disabled") => {}
            "-c" => {
                let setting = it.next().ok_or("Missing -c setting")?;
                let (key, value) = setting.split_once('=').ok_or("Missing setting value")?;
                let key = key.trim();
                if (matches!(
                    key,
                    "features.apps"
                        | "features.plugins"
                        | "features.multi_agent"
                        | "features.memories"
                ) && value.trim() != "false")
                    || (key == "features.hooks" && value.trim() != "true")
                {
                    return Err(format!("Unsafe supervised Codex feature: {key}"));
                }
                if !matches!(
                    key,
                    "analytics.enabled"
                        | "check_for_update_on_startup"
                        | "features.apps"
                        | "features.multi_agent"
                        | "features.plugins"
                        | "features.memories"
                        | "features.hooks"
                        | "projects"
                        | "hooks"
                ) {
                    return Err(format!("Unsupported Codex override {key}"));
                }
                probe.extend([a.clone(), setting.clone()]);
            }
            _ if it.peek().is_none()
                && (!a.starts_with('-') || a == "-")
                && !matches!(a.as_str(), "resume" | "fork" | "review" | "help") => {}
            _ => return Err(format!("Unsupported codex-exec option: {a}")),
        }
    }
    Ok(probe)
}

pub fn run(workspace: &Path, kernel: &Path, args: &[String], approve: bool) -> Result<(), String> {
    let ws = workspace.canonicalize().map_err(err)?;
    let mut probe = options(args)?;
    if approve
        && probe.chunks_exact(2).any(|p| {
            p[1].split('=')
                .next()
                .is_some_and(|k| matches!(k.trim(), "hooks" | "projects"))
        })
    {
        return Err("Scoped approval cannot be combined with manual trust settings".into());
    }
    let spec = protocol::load_spec(&ws, None)?.ok_or("Missing project policy")?;
    if let Some(crate::reviewed::Launch::Mcp { .. }) = crate::reviewed::check(&ws, &spec, approve)?
    {
        return Err("This project selected an MCP-only daily launcher. Use task or review the project setup.".into());
    }
    if spec.observe_mode || spec.allow_raw_shell || crate::daemon::is_simulation() {
        return Err("codex-exec needs enforcement, Safe-Exec and a live session".into());
    }
    protocol::require_audit(&ws, kernel, None)?;
    let key = audit::load_signing_key(None)?.ok_or("Run agents-lean keygen before codex-exec")?;
    // No signing secret or custom key path is passed to the model process.
    // Its hooks use the default key under the selected runtime directory.
    if audit::load_signing_key(Some(&audit::default_signing_key_path()))?.as_ref() != Some(&key) {
        return Err("codex-exec requires the same default runtime key in its hooks. Select the corresponding AGENT_GUARD_HOME.".into());
    }
    let approval = if approve {
        host_probe::isolated_approval(&ws, kernel)?
    } else {
        Vec::new()
    };
    probe.extend(approval.clone());
    let state = Arc::new(Mutex::new(Stream {
        workspace: Some(ws.clone()),
        ..Default::default()
    }));
    let socket = listener(state.clone())?;
    let home = socket.0.parent().unwrap().join("probe");
    let local_options = host_probe::coding_overrides(
        &ws,
        kernel,
        &probe,
        (approve || args.iter().any(|a| a == "--ignore-user-config")).then_some(home.as_path()),
    )?;
    let json_output = args.iter().any(|a| a == "--json");
    let mut process = host_probe::launcher()?;
    process.arg("exec").args(local_options).args(approval);
    if approve {
        for default in ["--ignore-user-config", "--ephemeral", "--no-read-memories"] {
            if !args.iter().any(|a| a == default) {
                process.arg(default);
            }
        }
    }
    if !args.iter().any(|a| a == "--no-subagents") {
        process.arg("--no-subagents");
    }
    if !args.iter().any(|a| a == "--web-search") {
        process.args(["--web-search", "disabled"]);
    }
    if !json_output {
        process.arg("--json");
    }
    if !args
        .iter()
        .any(|a| matches!(a.as_str(), "--sandbox" | "-s"))
    {
        process.args(["--sandbox", "workspace-write"]);
    }
    let mut child = process
        .args(args)
        .current_dir(&ws)
        .env(SOCKET, &socket.0)
        .env("AGENT_GUARD_EXPECT_POLICY_SHA256", &spec.hash)
        .env("AGENT_GUARD_EXPECT_DOCUMENT_SHA256", &spec.document_sha256)
        .env("AGENT_GUARD_EXPECT_POLICY_WORKSPACE", &ws)
        .env_remove("AGENT_GUARD_SESSION")
        .env_remove("AGENT_GUARD_SIGNING_KEY")
        .env_remove("AGENT_GUARD_SIGNING_KEY_FILE")
        .stdout(Stdio::piped())
        .spawn()
        .map_err(err)?;
    let stdout = child.stdout.take().ok_or("Missing Codex stream")?;
    state.lock().map_err(err)?.child = Some(child);
    let mut output = Output::new(json_output);
    let result = (|| -> Result<(), String> {
        for line in BufReader::new(stdout).lines() {
            let line = line.map_err(err)?;
            let e: Value = crate::strict_json::parse(&line).map_err(err)?;
            state.lock().map_err(err)?.event(&e)?;
            output.push(line, &e)?;
        }
        Ok(())
    })();
    let mut child = state
        .lock()
        .map_err(err)?
        .child
        .take()
        .ok_or("Missing supervised child")?;
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(err)?;
    let st = state.lock().map_err(err)?;
    // A non-interactive thread cannot continue once its process exits.
    // Keep the denied trace, but never direct a new task into its budget.
    if let Some(sid) = st.session.as_deref() {
        protocol::mark_host_task(&ws, Some(sid), false)?;
        if protocol::log_path(&ws, Some(sid))?
            .try_exists()
            .map_err(err)?
        {
            protocol::remember_attempt(&ws, sid)?;
        }
    }
    result?;
    if let Some(explanation) = &st.stalled {
        return Err(explanation.clone());
    }
    if !status.success() || !st.complete || !st.pending.is_empty() {
        return Err(format!(
            "Incomplete Codex run ({status}, {} unresolved commands)",
            st.pending.len()
        ));
    }
    let id = st.session.as_deref().ok_or("No Codex thread")?;
    if !st
        .startup
        .as_ref()
        .is_some_and(|(sid, n)| sid == id && (*n > 0) == spec.context_anchor)
    {
        return Err("Missing or inconsistent native SessionStart context receipt".into());
    }
    let path = protocol::log_path(&ws, Some(id))?;
    let verified = protocol::verify_log_full(&path, kernel, Some(&spec.hash), Some(&key), true)?;
    if verified.sealed_reference.is_none() {
        return Err("Missing supervised L1 pin or terminal seal".into());
    }
    if verified.document_sha256 != spec.document_sha256 {
        return Err("Codex used a different policy document".into());
    }
    if st.stop_head.as_deref() != Some(verified.final_hash.as_str()) {
        return Err("Trace differs from the head recorded at Stop".into());
    }
    if !verified.complete() {
        return Err(verified.completion_summary());
    }
    st.reconcile(
        &ws,
        &protocol::read_protocol_entries(&path)?,
        &verified.final_hash,
    )?;
    protocol::certify_l1(
        &path,
        kernel,
        &spec,
        &verified.final_hash,
        "typed",
        true,
        &key,
    )?;
    eprintln!("[agents.lean] Stop chain head {}", verified.final_hash);
    eprintln!(
        "[agents.lean] Signed Codex session {id} replayed. {} command receipts. {}",
        st.items.len(),
        verified.completion_summary()
    );
    output.release()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(phase: &str, id: &str) -> Value {
        json!({"session":"t","phase":phase,"id":id,"command":"grep -nE 'a|b' x"})
    }
    fn event(phase: &str, id: &str, exit: Value) -> Value {
        json!({"type":phase,"item":{"id":id,"type":"command_execution","command":"/bin/zsh -lc \"grep -nE 'a|b' x\"",
            "aggregated_output":"{\"exit_code\":0}","status":if phase=="item.started"{"in_progress"}else{"completed"},"exit_code":exit}})
    }
    #[test]
    fn real_reconnect_notice_does_not_settle_a_call_or_change_threads() {
        let mut state = Stream::default();
        state
            .event(&json!({"type":"thread.started","thread_id":"t"}))
            .unwrap();
        state.request(&request("pre", "abc")).unwrap();
        state.event(&json!({"type":"error","message":"Reconnecting... 2/5 (stream disconnected before completion: tls handshake eof)"})).unwrap();
        assert_eq!(state.pending.len(), 1);
        assert!(
            state
                .event(&json!({"type":"thread.started","thread_id":"t2"}))
                .is_err()
        );
        assert!(state.event(&json!({"type":"turn.completed"})).is_err());
        assert!(
            state
                .event(&json!({"type":"error","message":"Unknown failure"}))
                .is_err()
        );
        assert!(state.event(&json!({"type":"turn.failed"})).is_err());
    }
    #[test]
    fn codex_display_preserves_quoted_regex() {
        let expected = r"rg -n -C 10 'bind\(|bind_partial|def tool\(' sdk.py";
        for display in [
            r#"/bin/zsh -lc "rg -n -C 10 'bind\(|bind_partial|def tool\(' sdk.py""#,
            r#"/bin/zsh -lc "rg -n -C 10 'bind\\(|bind_partial|def tool\\(' sdk.py""#,
        ] {
            assert_eq!(command(&json!({"command":display})).unwrap(), expected)
        }
    }

    #[test]
    fn exact_commands_only_once() {
        let mut state = Stream::default();
        assert!(state.request(&request("pre", "a")).is_err());
        state
            .event(&json!({"type":"thread.started","thread_id":"t"}))
            .unwrap();
        state.request(&request("pre", "a")).unwrap();
        assert!(state.request(&request("pre", "b")).is_err());
        assert!(state.request(&request("post", "a")).unwrap().is_none());
        let mut different = event("item.started", "1", Value::Null);
        different["item"]["command"] = json!("/bin/zsh -lc 'whoami'");
        assert!(state.event(&different).is_err());
        state
            .event(&event("item.started", "1", Value::Null))
            .unwrap();
        assert!(
            state
                .event(&event("item.completed", "2", json!(0)))
                .is_err()
        );
        assert!(
            state
                .event(&event("item.completed", "1", Value::Null))
                .is_err()
        );
        state
            .event(&event("item.completed", "1", json!(1)))
            .unwrap();
        assert!(
            state
                .event(&event("item.completed", "1", json!(0)))
                .is_err()
        );
        assert!(state.request(&request("post", "b")).is_err());
        let r = state.request(&request("post", "a")).unwrap().unwrap();
        assert_eq!(r["exit_code"], 1);
        assert!(state.request(&request("post", "a")).is_err());
        assert!(state.request(&request("pre", "a")).is_err());
    }
    #[test]
    fn supervised_turn_accounts_for_files_and_all_commands() {
        let ws = std::env::current_dir().unwrap();
        let mut stream = Stream::default();
        stream
            .event(&json!({"type":"thread.started","thread_id":"t"}))
            .unwrap();
        stream.request(&request("pre", "a")).unwrap();
        assert!(stream.event(&json!({"type":"turn.completed"})).is_err());
        stream
            .event(&event("item.started", "i", Value::Null))
            .unwrap();
        let mut completed = event("item.completed", "i", json!(0));
        completed["item"]["aggregated_output"] = json!("");
        stream.event(&completed).unwrap();
        let r = stream.request(&request("post", "a")).unwrap().unwrap();
        assert_eq!(r["outputBytes"], 0);
        let mut events =
            vec![json!({"hash":"head","kind":"commit","channel":"hook","codexExec":r})];
        stream.reconcile(&ws, &events, "head").unwrap();
        assert!(
            stream
                .reconcile(&ws, &[json!({"hash":"head"})], "head")
                .is_err()
        );
        stream.event(&json!({"type":"item.completed","item":{"type":"file_change","status":"completed","changes":[{"path":"file.rs","kind":"update"}]}})).unwrap();
        assert!(stream.reconcile(&ws, &events, "head").is_err());
        events.push(json!({"hash":"h2","kind":"commit","channel":"patch","event":{"ok":true,"call":{"args":{"path":"file.rs"}}}}));
        stream.reconcile(&ws, &events, "h2").unwrap();
        assert!(stream.reconcile(&ws, &events, "head").is_err());
        assert!(stream.event(&json!({"type":"turn.completed"})).is_err());
        let stop = json!({"session":"t","phase":"stop","chainHead":"a".repeat(64)});
        stream.request(&stop).unwrap();
        assert!(stream.request(&stop).is_err());
        assert!(stream.request(&request("pre", "late")).is_err());
        assert!(
            stream
                .event(&event("item.started", "late", Value::Null))
                .is_err()
        );
        stream.event(&json!({"type":"turn.completed"})).unwrap();
        assert!(stream.event(&json!({"type":"turn.completed"})).is_err());
    }
    #[test]
    fn repeated_blocked_stop_aborts_without_authorizing_or_releasing_the_answer() {
        let mut st = Stream {
            session: Some("t".into()),
            ..Default::default()
        };
        let blocked = json!({"phase":"stop-blocked","session":"t","violations":["needed-edit"]});
        st.request(&blocked).unwrap();
        assert!(st.stalled.is_none());
        st.edits.push("client.py".into());
        st.request(&blocked).unwrap();
        assert!(st.stalled.is_none());
        st.request(&blocked).unwrap();
        assert!(st.stalled.as_ref().unwrap().contains("needed-edit"));
        assert!(!st.complete && st.stop_head.is_none());
        assert!(
            st.request(&json!({"phase":"stop","session":"t","chainHead":"a".repeat(64)}))
                .is_err()
        );
        let mut out = Output::new(true);
        out.push("unverified".into(),&json!({"type":"item.completed","item":{"type":"agent_message","phase":"final_answer"}})).unwrap();
        out.push("end".into(), &json!({"type":"turn.completed"}))
            .unwrap();
        assert_eq!(out.final_lines, ["unverified", "end"]);
    }

    #[test]
    fn stop_head_requires_live_matching_session_and_no_pending_commands() {
        let mut state = Stream::default();
        let mut stop = json!({"session":"t","phase":"stop","chainHead":"b".repeat(64)});
        assert!(state.request(&stop).is_err());
        state
            .event(&json!({"type":"thread.started","thread_id":"t"}))
            .unwrap();
        stop["session"] = json!("other");
        assert!(state.request(&stop).is_err());
        stop["session"] = json!("t");
        stop["chainHead"] = json!("not a head");
        assert!(state.request(&stop).is_err());
        stop["chainHead"] = json!("b".repeat(64));
        state.request(&request("pre", "a")).unwrap();
        assert!(state.request(&stop).is_err());
        assert!(state.stop_head.is_none());
    }
    #[test]
    fn supervised_exec_rejects_unsafe_launch_modes() {
        for value in [
            "--dangerously-bypass-hook-trust",
            "--trust",
            "--cloud",
            "--cd",
            "--worktree",
            "--dangerously-bypass-approvals-and-sandbox",
        ] {
            assert!(options(&[value.into()]).is_err());
        }
        for unsafe_override in [
            "features.apps=true",
            "features.plugins=true",
            "features.hooks=false",
            "features.multi_agent=true",
            "mcp_servers={}",
            "features.memories=true",
        ] {
            assert!(options(&["-c".into(), unsafe_override.into()]).is_err());
        }
        assert!(options(&["--sandbox".into(), "danger-full-access".into()]).is_err());
        assert!(options(&["--model".into(), "m".into(), "my task".into()]).is_ok());
    }
}
