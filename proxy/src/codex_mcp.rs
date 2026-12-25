//! A single Codex turn with a dedicated, declared stdio MCP service.
//! The parent keeps the actual proxy and server alive after Codex disconnects.
//! Browser cleanup therefore takes the same authorization and receipt path.
use crate::{
    audit::{self, sha256_hex},
    codex_exec, daemon, host_probe, mcp, protocol, strict_json,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::io::{self, BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Service {
    name: String,
    command: PathBuf,
    #[serde(default)]
    args: Vec<String>,
    tools: Vec<String>,
    #[serde(default)]
    close_owned_pages: bool,
}
impl Service {
    fn parse(raw: &[u8], spec: &protocol::ProtocolSpec) -> Result<Self, String> {
        let s: Self =
            serde_json::from_value(strict_json::parse_bytes(raw).map_err(err)?).map_err(err)?;
        let valid = |name: &str| {
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        };
        let tools: HashSet<_> = s.tools.iter().map(String::as_str).collect();
        if !valid(&s.name)
            || !s.command.is_absolute()
            || !s.command.is_file()
            || s.args.iter().any(|a| a.contains('\0'))
            || tools.is_empty()
            || tools.len() != s.tools.len()
            || tools
                .iter()
                .any(|n| !valid(n) || matches!(*n, "guard_status" | "guard_checklist"))
        {
            return Err("Supply one absolute MCP executable and a nonempty, unique list of named upstream tools".into());
        }
        if !spec.contracts.is_empty() && tools.iter().any(|n| !spec.contracts.contains_key(*n)) {
            return Err("MCP selection includes a tool outside the policy inventory".into());
        }
        if s.close_owned_pages
            && (!spec
                .presets
                .iter()
                .any(|p| p == "browser/strict-active-tab")
                || !["list_pages", "new_page", "close_page"]
                    .iter()
                    .all(|n| tools.contains(*n)))
        {
            return Err("close_owned_pages needs browser/strict-active-tab and list_pages, new_page, close_page".into());
        }
        Ok(s)
    }
}

// The selected executable runs before any ordinary tool call. Don't let a
// writable project choose it or replace the approved operator configuration.
fn inspect_service(
    path: &Path,
    ws: &Path,
    spec: &protocol::ProtocolSpec,
) -> Result<(Service, crate::reviewed::Launch), String> {
    let file = path.canonicalize().map_err(err)?;
    if path.is_symlink() || file.starts_with(ws) || !file.is_file() {
        return Err("Supply a regular service file outside the editable workspace".into());
    }
    let raw = std::fs::read(&file).map_err(err)?;
    let service = Service::parse(&raw, spec)?;
    if service.command.canonicalize().map_err(err)?.starts_with(ws) {
        return Err("Select an MCP executable outside the editable workspace".into());
    }
    let launch = crate::reviewed::Launch::Mcp {
        file,
        sha256: sha256_hex(&raw),
    };
    Ok((service, launch))
}

pub(crate) fn review_service(
    path: &Path,
    ws: &Path,
    spec: &protocol::ProtocolSpec,
) -> Result<crate::reviewed::Launch, String> {
    let (service, launch) = inspect_service(path, ws, spec)?;
    if let crate::reviewed::Launch::Mcp { sha256, .. } = &launch {
        println!(
            "[OK  ] MCP {} ({} tools). Service SHA-256 {sha256}",
            service.name,
            service.tools.len()
        );
    }
    Ok(launch)
}

// Launched only as the native MCP transport. No configuration or signing key
// travels over this connection. The owner has a private, single-use socket.
pub fn bridge(args: &[String]) -> Result<(), String> {
    let [path] = args else {
        return Err("Expected one private socket".into());
    };
    let mut server = UnixStream::connect(path).map_err(err)?;
    let mut out = server.try_clone().map_err(err)?;
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut out);
        let _ = out.shutdown(Shutdown::Write);
    });
    let mut sink = io::stdout().lock();
    for line in BufReader::new(&mut server).lines() {
        writeln!(sink, "{}", line.map_err(err)?).map_err(err)?;
        sink.flush().map_err(err)?;
    }
    Ok(())
}

#[derive(Clone)]
struct Scope {
    ws: PathBuf,
    kernel: PathBuf,
    exe: PathBuf,
    service: Service,
    session: String,
    policy: String,
    document: String,
}
impl Scope {
    fn controls(&self, socket: &Path, home: &Path) -> Result<Vec<String>, String> {
        let s = &self.service;
        let args = json!(["codex-stdio", socket]);
        let config = format!(
            "mcp_servers={{{}={{command={},args={},enabled_tools={},default_tools_approval_mode=\"approve\",required=true,enabled=true,startup_timeout_sec=25,tool_timeout_sec=75}}}}",
            s.name,
            json!(self.exe),
            args,
            json!(s.tools)
        );
        let mut flags = Vec::new();
        let hidden = [
            "apps",
            "plugins",
            "memories",
            "multi_agent",
            "shell_tool",
            "unified_exec",
            "hooks",
        ];
        for k in hidden {
            flags.extend(["-c".into(), format!("features.{k}=false")]);
        }
        for v in [
            "analytics.enabled=false",
            "check_for_update_on_startup=false",
            &config,
        ] {
            flags.extend(["-c".into(), v.into()]);
        }
        std::fs::create_dir(home).map_err(err)?;
        let (hooks, cfg) = host_probe::inventory(&self.ws, &flags, Some(home), true)?;
        let available: Vec<_> = cfg["mcp_servers"]
            .as_object()
            .ok_or("Missing MCP inventory")?
            .iter()
            .filter(|(_, v)| v["enabled"] != false)
            .collect();
        let current = &cfg["mcp_servers"][&s.name];
        if available.len() != 1
            || available[0].0 != &s.name
            || current["command"] != json!(self.exe)
            || current["args"] != args
            || current["enabled_tools"] != json!(s.tools)
            || hidden.iter().any(|k| cfg["features"][k] != false)
            || !hooks["data"][0]["hooks"]
                .as_array()
                .is_some_and(|h| h.iter().all(|e| e["enabled"] == false))
        {
            return Err("Host did not confirm the single MCP scope with shell, hooks and other tools disabled".into());
        }
        eprintln!(
            "[agents.lean] Local MCP scope confirmed. {} tools on {}.",
            s.tools.len(),
            s.name
        );
        Ok(flags)
    }

    fn trace(&self) -> Result<PathBuf, String> {
        protocol::log_path(&self.ws, Some(&self.session))
    }
    fn verified(&self) -> Result<protocol::VerifyReport, String> {
        let key = audit::load_signing_key(None)?.ok_or("Missing runtime key")?;
        let report = protocol::verify_log_full(
            &self.trace()?,
            &self.kernel,
            Some(&self.policy),
            Some(&key),
            true,
        )?;
        if report.document_sha256 != self.document
            || report.policies != 1
            || report.observe_only
            || report.simulation
            || report.pending != 0
            || report.inconclusive != 0
        {
            return Err("Missing receipts or policy changed".into());
        }
        Ok(report)
    }
}

// Only count pages established by signed, successfully committed browser events.
// The live ledger and the policy check each close independently again.
fn owned(entries: &[Value]) -> Result<BTreeSet<u64>, String> {
    let mut pages = BTreeSet::new();
    for e in entries
        .iter()
        .filter(|e| e["kind"] == "commit" && e["channel"] == "mcp" && e["event"]["ok"] == true)
    {
        let v = &e["event"];
        match v["call"]["tool"].as_str() {
            Some("new_page") => {
                pages.insert(v["out"]["pageId"].as_u64().ok_or("Unknown opened page")?);
            }
            Some("close_page") => {
                pages.remove(
                    &v["call"]["args"]["pageId"]
                        .as_u64()
                        .ok_or("Unknown closed page")?,
                );
            }
            _ => {}
        }
    }
    Ok(pages)
}

struct Proxy {
    child: Child,
    input: Option<ChildStdin>,
    responses: mpsc::Receiver<String>,
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.input.take();
        // Closing stdin lets the upstream own its normal shutdown.
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proxy {
    fn connect(s: &Scope) -> Result<Self, String> {
        let mut child = Command::new(&s.exe)
            .arg("proxy")
            .arg("--workspace")
            .arg(&s.ws)
            .arg("--kernel")
            .arg(&s.kernel)
            .args(["--session", &s.session, "--"])
            .arg(&s.service.command)
            .args(&s.service.args)
            .current_dir(&s.ws)
            .env("AGENT_GUARD_L1_REFERENCE", "typed")
            .env("AGENT_GUARD_EXPECT_POLICY_SHA256", &s.policy)
            .env("AGENT_GUARD_EXPECT_DOCUMENT_SHA256", &s.document)
            .env("AGENT_GUARD_EXPECT_POLICY_WORKSPACE", &s.ws)
            .env_remove("AGENT_GUARD_SIGNING_KEY")
            .env_remove("AGENT_GUARD_SIGNING_KEY_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(err)?;
        let input = child.stdin.take();
        let output = child.stdout.take().ok_or("Missing MCP pipe")?;
        let (tx, responses) = mpsc::sync_channel(64);
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            input,
            responses,
        })
    }

    // One in-flight call per private session. A missing reply, unsolicited
    // request or mismatched response is never evidence of completion.
    fn exchange(
        &mut self,
        msg: &Value,
        mut stream: Option<&mut UnixStream>,
    ) -> Result<Value, String> {
        let input = self.input.as_mut().ok_or("MCP is closed")?;
        writeln!(input, "{msg}").map_err(err)?;
        input.flush().map_err(err)?;
        if msg.get("id").is_none() {
            return Ok(Value::Null);
        }
        let deadline = Instant::now() + Duration::from_secs(80);
        loop {
            let line = self
                .responses
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|e| format!("Missing guarded reply: {e}"))?;
            let reply = strict_json::parse(&line).map_err(err)?;
            if reply.get("id").is_some() {
                if reply["id"] != msg["id"]
                    || reply["jsonrpc"] != "2.0"
                    || reply.get("method").is_some()
                {
                    return Err("MCP response differs from the active request".into());
                }
                return Ok(reply);
            }
            if let Some(s) = stream.as_mut() {
                writeln!(s, "{line}").map_err(err)?;
            }
        }
    }
}

#[derive(Default)]
struct Activity {
    requests: Vec<(String, bool)>,
    calls: Vec<Value>,
    cleanup: usize,
    listed: bool,
}

// The gateway serializes operations, including any approved cleanup. Compare
// that sequence with the signed *original* request hashes, before projection.
// Automatic inventory calls have separate tickets and never satisfy a model call.
fn reconcile(entries: &[Value], requests: &[(String, bool)]) -> Result<(), String> {
    let mut observed = Vec::new();
    let mut receipts = std::collections::HashMap::new();
    for entry in entries {
        match entry["kind"].as_str() {
            Some("policy") => continue,
            Some("commit") if entry["channel"] == "mcp" => {
                let check = entry["checkSeq"].as_u64().ok_or("Missing check sequence")?;
                if receipts
                    .insert(
                        check,
                        entry["event"]["ok"]
                            .as_bool()
                            .ok_or("Missing receipt result")?,
                    )
                    .is_some()
                {
                    return Err("Duplicate MCP receipt".into());
                }
            }
            Some("check") if entry["channel"] == "mcp" => observed.push(entry),
            _ => return Err("Unexpected operation in supervised MCP session".into()),
        }
    }
    let mut expected = requests.iter();
    for e in observed {
        let id = e["toolUseId"].as_str().ok_or("Missing tool use identity")?;
        let seq = e["seq"].as_u64().ok_or("Missing sequence")?;
        let ok = if e["allow"] == true {
            receipts.remove(&seq).ok_or("Missing supervised response")?
        } else if e["allow"] == false && !receipts.contains_key(&seq) {
            false
        } else {
            return Err("Unexpected MCP receipt".into());
        };
        if id.starts_with("inventory-mcp-") {
            if !matches!(
                e["call"]["tool"].as_str(),
                Some("list_pages" | "browser_tabs")
            ) {
                return Err("Unexpected inventory operation".into());
            }
            continue;
        }
        let (hash, delivered) = expected.next().ok_or("Unrequested MCP dispatch")?;
        if e["requestHash"] != *hash || ok != *delivered {
            return Err(format!(
                "MCP receipt differs from the original request or result at #{seq}"
            ));
        }
    }
    if expected.next().is_some() || !receipts.is_empty() {
        return Err("Missing MCP decision or extra receipt".into());
    }
    Ok(())
}

fn tag(name: &str, args: &Value, ok: bool) -> Value {
    json!({"tool":name,"args_sha256":sha256_hex(args.to_string().as_bytes()),"ok":ok})
}

fn serve(server: UnixListener, s: Scope, telemetry: bool) -> Result<Activity, String> {
    let (mut client, _) = server.accept().map_err(err)?;
    drop(server);
    let mut activity = Activity::default();
    let mut proxy = None;
    let input = client.try_clone().map_err(err)?;
    for line in BufReader::new(input).lines() {
        let msg = strict_json::parse(&line.map_err(err)?).map_err(err)?;
        if let Some(problem) = mcp::rpc_problem(&msg) {
            if msg["method"] == "tools/call" {
                return Err("Malformed supervised tool call".into());
            }
            // Some native clients probe server/discover before initialize.
            // Use the proxy's protocol error and keep the handshake open.
            writeln!(client, "{problem}").map_err(err)?;
            continue;
        }
        let op = msg["method"].as_str().unwrap_or("");
        let name = msg["params"]["name"].as_str().unwrap_or("");
        if op == "tools/call" && (!activity.listed || !s.service.tools.iter().any(|n| n == name)) {
            return Err("Tool outside approved MCP selection".into());
        }
        if proxy.is_none() {
            if op != "initialize" {
                return Err("Missing MCP initialization".into());
            }
            proxy = Some(Proxy::connect(&s)?);
        }
        let start = Instant::now();
        let reply = proxy.as_mut().unwrap().exchange(&msg, Some(&mut client))?;
        if op == "tools/list" {
            let list = reply["result"]["tools"]
                .as_array()
                .ok_or("Missing tools/list reply")?;
            if !s
                .service
                .tools
                .iter()
                .all(|n| list.iter().filter(|v| v["name"] == *n).count() == 1)
            {
                return Err("Missing or repeated tool in the live MCP inventory".into());
            }
            activity.listed = true;
        }
        if op == "tools/call" {
            let args = msg["params"]
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let ok = reply.get("error").is_none() && reply["result"]["isError"] != true;
            activity
                .requests
                .push((protocol::request_digest(name, &args), ok));
            let item = tag(name, &args, ok);
            let mut metric = item.clone();
            metric["elapsed_ms"] = json!(start.elapsed().as_micros() as f64 / 1000.);
            if telemetry {
                eprintln!("[agents.lean] MCP request {metric}");
            }
            activity.calls.push(item);
        }
        if !reply.is_null() {
            writeln!(client, "{reply}").map_err(err)?;
        }
    }
    let mut proxy = proxy.ok_or("Codex did not open the MCP service")?;
    if activity.calls.is_empty() {
        return Err("No MCP work observed".into());
    }
    if s.service.close_owned_pages {
        s.verified()?;
        let entries = protocol::read_protocol_entries(&s.trace()?)?;
        for page in owned(&entries)? {
            let msg = json!({"id":format!("guard-finalize-{page}"),"jsonrpc":"2.0","method":"tools/call",
                "params":{"name":"close_page","arguments":{"pageId":page}}});
            let t = Instant::now();
            let reply = proxy.exchange(&msg, None)?;
            if reply.get("error").is_some()
                || !reply["result"].is_object()
                || reply["result"]["isError"] == true
            {
                return Err(format!("Guarded cleanup did not close page {page}"));
            }
            let metric = json!({"pageId":page,"elapsed_ms":t.elapsed().as_micros() as f64/1000.});
            if telemetry {
                eprintln!("[agents.lean] MCP cleanup {metric}");
            }
            activity.requests.push((
                protocol::request_digest("close_page", &msg["params"]["arguments"]),
                true,
            ));
            activity.cleanup += 1;
        }
    }
    Ok(activity)
}

fn stream(
    child: &mut Child,
    service: &str,
    output: &mut codex_exec::Output,
) -> Result<Vec<Value>, String> {
    let out = child.stdout.take().ok_or("Missing Codex stream")?;
    let mut native = Vec::new();
    let mut complete = false;
    let mut start = false;
    let mut thread = false;
    let mut active = std::collections::HashMap::new();
    let mut ended = HashSet::new();
    for line in BufReader::new(out).lines() {
        let line = line.map_err(err)?;
        let e = strict_json::parse(&line).map_err(err)?;
        if complete {
            return Err("Unexpected event after Codex turn".into());
        }
        match e["type"].as_str() {
            Some("thread.started") if !thread && e["thread_id"].is_string() => thread = true,
            Some("thread.started") => return Err("Codex switched threads".into()),
            Some("error")
                if !e["message"]
                    .as_str()
                    .is_some_and(|text| text.starts_with("Reconnecting...")) =>
            {
                return Err("Native Codex turn failed".into());
            }
            Some("turn.started") if thread && !start => start = true,
            Some("turn.completed") if start => complete = true,
            Some("turn.failed" | "turn.started" | "turn.completed") => {
                return Err("Expected exactly one successful turn".into());
            }
            Some("item.completed" | "item.started") => {
                let i = &e["item"];
                match i["type"].as_str() {
                    Some("mcp_tool_call") => {
                        let id = i["id"].as_str().ok_or("Missing native item ID")?.to_owned();
                        if i["server"] != service || !start {
                            return Err("Unsupervised service".into());
                        }
                        if e["type"] == "item.started" {
                            if active
                                .insert(id, json!([i["tool"], i["arguments"]]))
                                .is_some()
                            {
                                return Err("Repeated MCP item".into());
                            }
                        } else {
                            if active.remove(&id) != Some(json!([i["tool"], i["arguments"]]))
                                || !ended.insert(id)
                            {
                                return Err("Unexpected MCP receipt".into());
                            }
                            native.push(tag(
                                i["tool"].as_str().ok_or("Unknown native tool")?,
                                &i["arguments"],
                                i["status"] == "completed",
                            ));
                        }
                    }
                    Some(
                        "command_execution" | "file_change" | "web_search" | "collab_tool_call"
                        | "dynamic_tool_call" | "image_generation",
                    ) => return Err("Codex used an ungoverned channel".into()),
                    _ => {}
                }
            }
            _ => {}
        }
        output.push(line, &e)?;
    }
    if !complete || !active.is_empty() {
        return Err("Codex turn did not finish cleanly".into());
    }
    Ok(native)
}

const HELP: &str = "Use codex-mcp --service FILE [--workspace DIR] [--model MODEL] [--effort LEVEL] [--json] -- GOAL";

pub fn run(args: &[String]) -> Result<(), String> {
    let (flags, goal) = args.split_at(args.iter().position(|v| v == "--").ok_or(HELP)?);
    let [_, goal] = goal else {
        return Err(HELP.into());
    };
    if goal.starts_with('-')
        || goal.trim().is_empty()
        || matches!(goal.as_str(), "review" | "resume" | "help" | "fork")
    {
        return Err(HELP.into());
    }
    let mut workspace = std::env::current_dir().map_err(err)?;
    let mut service = None;
    let mut json_output = false;
    let mut model = vec![];
    let mut seen = HashSet::new();
    let mut it = flags.iter();
    while let Some(k) = it.next() {
        if !seen.insert(k) {
            return Err(HELP.into());
        }
        if k == "--json" {
            json_output = true;
            continue;
        }
        let value = it
            .next()
            .filter(|v| !v.starts_with('-') && !v.is_empty())
            .ok_or(HELP)?;
        match k.as_str() {
            "--workspace" => workspace = PathBuf::from(value),
            "--service" => service = Some(Path::new(value)),
            "--model" | "--effort" => model.extend([k, value]),
            _ => return Err(HELP.into()),
        }
    }
    let ws = workspace.canonicalize().map_err(err)?;
    let kernel = daemon::resolve_kernel_binary(None, &ws)?;
    let spec = protocol::load_spec(&ws, None)?.ok_or("Missing project policy")?;
    let approved = crate::reviewed::check(&ws, &spec, true)?;
    if spec.observe_mode || spec.allow_raw_shell || daemon::is_simulation() {
        return Err("codex-mcp requires a live enforced policy".into());
    }
    protocol::require_audit(&ws, &kernel, None)?;
    let (service, launch) = inspect_service(service.ok_or(HELP)?, &ws, &spec)?;
    if approved.as_ref().is_some_and(|prior| prior != &launch) {
        return Err("MCP selection differs from the reviewed daily launcher. Review setup --mcp-only --service FILE before changing it.".into());
    }
    let crate::reviewed::Launch::Mcp { sha256, .. } = launch else {
        return Err("Missing MCP service digest".into());
    };
    let key = audit::load_signing_key(None)?.ok_or("Run agents-lean keygen first")?;
    if audit::load_signing_key(Some(&audit::default_signing_key_path()))?.as_ref() != Some(&key) {
        return Err("Select the directory of the default runtime key with AGENT_GUARD_HOME".into());
    }
    let (socket, server, nonce) = codex_exec::local_socket()?;
    let session = format!("mcp-{}-{sha256}", &nonce[..24]);
    let scope = Scope {
        ws,
        kernel,
        exe: std::env::current_exe().map_err(err)?,
        service,
        session: session.clone(),
        policy: spec.hash.clone(),
        document: spec.document_sha256.clone(),
    };
    let ws = &scope.ws;
    let kb = &scope.kernel;
    let flags = scope.controls(&socket.0, &socket.0.parent().unwrap().join("probe"))?;
    eprintln!("[agents.lean] MCP session {session}");
    let mut child = host_probe::launcher()?
        .args([
            "exec",
            "--ignore-user-config",
            "--ephemeral",
            "--no-read-memories",
            "--no-subagents",
            "--web-search",
            "disabled",
            "--sandbox",
            "read-only",
            "--json",
        ])
        .args(model)
        .args(flags)
        .arg(goal)
        .current_dir(ws)
        .env_remove("AGENT_GUARD_SIGNING_KEY")
        .env_remove("AGENT_GUARD_SIGNING_KEY_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(err)?;
    let state = scope.clone();
    let worker = thread::spawn(move || serve(server, state, json_output));
    let mut output = codex_exec::Output::new(json_output);
    let native = stream(&mut child, &scope.service.name, &mut output);
    if native.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(err)?;
    // Wake a listener if the native host failed before opening its MCP client.
    drop(UnixStream::connect(&socket.0));
    let result = worker.join().map_err(|_| "MCP supervisor interrupted")?;
    if scope.trace()?.try_exists().map_err(err)? {
        protocol::remember_attempt(ws, &session)?;
    }
    let activity = result?;
    let mut native = native?;
    if !status.success() {
        return Err(format!("Codex exited with {status}"));
    }
    let mut calls = activity.calls;
    native.sort_by_key(Value::to_string);
    calls.sort_by_key(Value::to_string);
    if native != calls {
        return Err("MCP arguments or results differ from native events".into());
    }
    let report = scope.verified()?;
    let entries = protocol::read_protocol_entries(&scope.trace()?)?;
    reconcile(&entries, &activity.requests)?;
    if report.commits == 0 || (scope.service.close_owned_pages && !owned(&entries)?.is_empty()) {
        return Err("MCP checks or owned tabs were not reconciled".into());
    }
    let gate = protocol::check_stop_gate(ws, kb, None, Some(&session), None)?
        .ok_or("Missing final policy")?;
    if !gate.allow {
        return Err(format!("MCP Stop blocked: {:?}", gate.violations));
    }
    let verified = scope.verified()?;
    if !verified.complete()
        || verified.final_hash != gate.chain_head
        || verified.sealed_reference.as_deref() != Some("typed")
    {
        return Err(verified.completion_summary());
    }
    protocol::certify_l1(
        &scope.trace()?,
        kb,
        &spec,
        &verified.final_hash,
        "typed",
        true,
        &key,
    )?;
    eprintln!("[agents.lean] Stop chain head {}", verified.final_hash);
    eprintln!(
        "[agents.lean] Signed MCP session {session} replayed. {} model calls, {} cleanup calls, {} policy blocks. {}",
        calls.len(),
        activity.cleanup,
        verified.blocked,
        verified.completion_summary()
    );
    output.release()
}
