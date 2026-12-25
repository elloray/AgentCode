use crate::adapters::extract_mcp_jsonrpc_response;
use crate::mcp::{
    ProtocolMcpContext, WarmProtocolKernel, append_context_anchor_to_mcp_result,
    build_mcp_deny_response_pub, virtual_guard_tool_defs_pub,
};
use crate::protocol;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

/// Configuration for the zero-dependency Streamable HTTP / SSE MCP reverse proxy (`proxy-http`).
#[derive(Debug, Clone)]
pub struct HttpMcpConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub extra_headers: Vec<(String, String)>,
    pub proto_ctx: ProtocolMcpContext,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Runs a local Streamable HTTP / SSE MCP reverse proxy guarding a remote HTTP/HTTPS MCP server.
///
/// Every `tools/call` is evaluated through the compiled Lean 4 Universal Protocol kernel BEFORE
/// forwarding upstream (blocked calls NEVER leave localhost), and every upstream response (both
/// `application/json` and `text/event-stream` SSE) runs race-free `protocol::post_commit_ex`
/// before replying to the MCP client!
pub fn run_http_mcp_proxy(cfg: HttpMcpConfig) -> Result<(), String> {
    if !cfg.upstream_url.starts_with("http://") && !cfg.upstream_url.starts_with("https://") {
        return Err(format!(
            "invalid --upstream URL '{}': must start with http:// or https://",
            cfg.upstream_url
        ));
    }

    let listener = TcpListener::bind(&cfg.listen_addr)
        .map_err(|e| format!("failed binding proxy-http on '{}': {e}", cfg.listen_addr))?;

    let mode = if cfg.proto_ctx.observe {
        "observe"
    } else {
        "enforce"
    };
    eprintln!(
        "[agents.lean] Streamable HTTP/SSE MCP proxy listening on http://{} -> {} (mode={mode})",
        cfg.listen_addr, cfg.upstream_url
    );

    let warm_kernel = Arc::new(WarmProtocolKernel::new(cfg.proto_ctx.kernel_bin.clone()));
    let shared = Arc::new(cfg);
    let call_counter = Arc::new(AtomicU64::new(0));

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let cfg_c = Arc::clone(&shared);
                let ctr_c = Arc::clone(&call_counter);
                let wk_c = Arc::clone(&warm_kernel);
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, &cfg_c, &ctr_c, &wk_c) {
                        eprintln!("[agents.lean proxy-http] connection error: {e}");
                    }
                });
            }
            Err(e) => {
                eprintln!("[agents.lean proxy-http] accept error: {e}");
            }
        }
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    cfg: &HttpMcpConfig,
    call_counter: &AtomicU64,
    warm_kernel: &WarmProtocolKernel,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));

    let req = match read_http_request(&mut stream)? {
        Some(r) => r,
        None => return Ok(()),
    };

    if req.method == "GET" && req.target == "/_agents_lean_health" {
        let body = json!({
            "ok": true,
            "proxy": "agents.lean",
            "upstream": cfg.upstream_url,
        })
        .to_string()
        .into_bytes();
        return write_http_response(
            &mut stream,
            &HttpResponse {
                status_code: 200,
                status_text: "OK".to_string(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body,
            },
        );
    }

    if !(req.method.eq_ignore_ascii_case("POST")
        || req.method.eq_ignore_ascii_case("GET") && req.body.is_empty())
    {
        return write_http_response(
            &mut stream,
            &json_error_response(
                405,
                "Method Not Allowed",
                "Only MCP POST or SSE GET supported",
            ),
        );
    }
    let resp = if req.method.eq_ignore_ascii_case("POST") {
        handle_mcp_post(&req, cfg, call_counter, warm_kernel)
    } else {
        forward_to_upstream(&req, &req.body, cfg).unwrap_or_else(|e| {
            json_error_response(502, "Bad Gateway", &format!("upstream error: {e}"))
        })
    };

    write_http_response(&mut stream, &resp)
}

fn handle_mcp_post(
    req: &HttpRequest,
    cfg: &HttpMcpConfig,
    call_counter: &AtomicU64,
    warm_kernel: &WarmProtocolKernel,
) -> HttpResponse {
    let parsed: Value = match crate::strict_json::parse_bytes(&req.body) {
        Ok(v) => v,
        Err(e) => {
            let err_rpc = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            });
            return json_rpc_http_ok(&err_rpc);
        }
    };

    if let Some(err) = crate::mcp::rpc_problem(&parsed) {
        return json_rpc_http_ok(&err);
    }
    handle_single_jsonrpc(req, &parsed, cfg, call_counter, warm_kernel)
}

fn response_message(response: &HttpResponse, id: &Value) -> Option<Value> {
    if header_value(&response.headers, "content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
    {
        extract_sse_jsonrpc_message(&response.body, Some(id))
    } else {
        crate::strict_json::parse_bytes(&response.body).ok()
    }
}

fn handle_single_jsonrpc(
    req: &HttpRequest,
    msg: &Value,
    cfg: &HttpMcpConfig,
    call_counter: &AtomicU64,
    warm_kernel: &WarmProtocolKernel,
) -> HttpResponse {
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = msg.get("id").cloned().unwrap_or(Value::Null);

    if method == "tools/list" {
        return match forward_to_upstream(req, &req.body, cfg) {
            Ok(mut up_resp) => {
                // Passively capture real remote MCP tool schemas & check AGENTS.md rules!
                let is_sse = header_value(&up_resp.headers, "content-type")
                    .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
                    .unwrap_or(false);
                let list_val = if is_sse {
                    extract_sse_jsonrpc_message(&up_resp.body, Some(&id))
                } else {
                    crate::strict_json::parse_bytes(&up_resp.body).ok()
                };
                if let Some(tools) = list_val
                    .as_ref()
                    .and_then(|m| m.get("result"))
                    .and_then(|r| r.get("tools"))
                    .and_then(|t| t.as_array())
                {
                    let warns = crate::tool_discovery::record_and_check_mcp_tools(
                        &cfg.proto_ctx.workspace,
                        &cfg.proto_ctx.kernel_bin,
                        cfg.proto_ctx.agents_md.as_deref(),
                        &format!("mcp:{}", cfg.upstream_url),
                        tools,
                    );
                    for w in warns {
                        eprintln!("[agents.lean WARNING] {w}");
                    }
                }
                up_resp.body = inject_virtual_tools_into_response(&up_resp.headers, &up_resp.body);
                up_resp
            }
            Err(e) => json_error_response(502, "Bad Gateway", &e),
        };
    }

    if method != "tools/call" {
        return forward_to_upstream(req, &req.body, cfg)
            .unwrap_or_else(|e| json_error_response(502, "Bad Gateway", &e));
    }

    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let tool_name = params
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("<missing>");
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let pctx = &cfg.proto_ctx;

    // 0. Serve read-only Virtual MCP Introspection tools locally (never hit upstream!)
    if matches!(tool_name, "guard_status" | "guard_checklist") {
        let res = if tool_name == "guard_checklist" {
            protocol::checklist_summary(
                &pctx.workspace,
                &pctx.kernel_bin,
                pctx.agents_md.as_deref(),
                pctx.session.as_deref(),
            )
        } else {
            protocol::status_summary(
                &pctx.workspace,
                &pctx.kernel_bin,
                pctx.agents_md.as_deref(),
                pctx.session.as_deref(),
            )
        };
        return match res {
            Ok(val) => {
                let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                json_rpc_http_ok(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": false,
                        "content": [{"type": "text", "text": pretty}],
                        "structuredContent": val
                    }
                }))
            }
            Err(e) => json_rpc_http_ok(&build_mcp_deny_response_pub(
                &id,
                tool_name,
                "guardIntrospectionError",
                "fail_closed_runtime",
                &e,
                None,
                "Verify AGENTS.md syntax via 'agents-lean check'.",
            )),
        };
    }

    let seq_num = call_counter.fetch_add(1, Ordering::Relaxed) + 1;
    let tool_use_id = format!("http-mcp-{}-{seq_num}", std::process::id());
    let session = match protocol::resolve_session(&pctx.workspace, pctx.session.as_deref()) {
        Ok(s) => s.unwrap_or_else(|| "default".into()),
        Err(e) => return json_error_response(409, "Ambiguous task", &e),
    };

    if let Err(why) = crate::mcp::guard_inventory(
        pctx,
        warm_kernel,
        &session,
        &tool_use_id,
        tool_name,
        &arguments,
        |request| {
            let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
            let upstream = forward_to_upstream(req, &body, cfg)?;
            if !(200..300).contains(&upstream.status_code) {
                return Err("HTTP inventory request failed".into());
            }
            response_message(&upstream, &request["id"])
                .ok_or_else(|| "Missing browser inventory response".into())
        },
    ) {
        return json_rpc_http_ok(&build_mcp_deny_response_pub(
            &id,
            tool_name,
            "inventory",
            "fail_closed_runtime",
            &why,
            None,
            "Check the browser inventory and resolve any pending receipt.",
        ));
    }

    // 1. Lean 4 Universal Protocol Pre-Check using persistent warm kernel (honors native `mode: observe`)
    let mut protocol_active = false;
    let mut loaded_spec: Option<protocol::ProtocolSpec> = None;
    let eff_observe;
    match protocol::load_spec(&pctx.workspace, pctx.agents_md.as_deref()) {
        Ok(Some(spec)) => {
            eff_observe = pctx.observe || spec.observe_mode;
            match warm_kernel.with_kernel(|k| {
                protocol::pre_check_with_kernel_ex(
                    k,
                    &pctx.workspace,
                    &spec,
                    Some(&session),
                    tool_name,
                    &arguments,
                    protocol::CallContext {
                        channel: crate::protocol::Channel::Mcp,
                        tool_use_id: Some(&tool_use_id),
                        cwd: None,
                        agent_id: pctx.agent_id.as_deref(),
                        wait_approval_secs: pctx.wait_approval_secs,
                        now_ts: None,
                        observe_mode: eff_observe,
                    },
                )
            }) {
                Ok(dec) => {
                    protocol_active = true;
                    if !dec.allow {
                        let ids: Vec<&str> =
                            dec.violations.iter().map(|(i, _)| i.as_str()).collect();
                        let hints: Vec<&str> =
                            dec.violations.iter().map(|(_, h)| h.as_str()).collect();
                        let reason = format!(
                            "Protocol rule(s) [{}] not satisfied for '{tool_name}' (log #{}).",
                            ids.join(", "),
                            dec.seq
                        );
                        if eff_observe && !dec.hard_deny {
                            eprintln!(
                                "[agents.lean proxy-http OBSERVE] WOULD BLOCK tool={tool_name}: {reason}"
                            );
                        } else {
                            let deny = build_mcp_deny_response_pub(
                                &id,
                                tool_name,
                                "protocolRuleViolated",
                                "checkFast_eq_allowed",
                                &reason,
                                None,
                                &hints.join("\n"),
                            );
                            return json_rpc_http_ok(&deny);
                        }
                    }
                    loaded_spec = Some(spec);
                }
                Err(e) => {
                    let deny = build_mcp_deny_response_pub(
                        &id,
                        tool_name,
                        "protocolError",
                        "fail_closed_runtime",
                        &format!("Protocol check failed (fail-closed): {e}"),
                        None,
                        "Verify ```agent-protocol syntax via 'agents-lean check'.",
                    );
                    return json_rpc_http_ok(&deny);
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            let deny = build_mcp_deny_response_pub(
                &id,
                tool_name,
                "protocolError",
                "fail_closed_runtime",
                &format!("Protocol check failed (fail-closed): {e}"),
                None,
                "Verify ```agent-protocol syntax via 'agents-lean check'.",
            );
            return json_rpc_http_ok(&deny);
        }
    }

    if !protocol_active {
        return json_error_response(403, "Forbidden", "Pre-check unavailable");
    }
    // 2. Forward allowed call to upstream HTTP/HTTPS MCP server
    let forward_body = serde_json::to_vec(msg).unwrap_or_else(|_| req.body.clone());
    let mut up_resp = match forward_to_upstream(req, &forward_body, cfg) {
        Ok(r) => r,
        Err(e) => {
            return json_error_response(502, "Bad Gateway", &format!("upstream error: {e}"));
        }
    };

    // Commit either JSON or SSE against the requested ID.
    if protocol_active {
        let rpc_msg = response_message(&up_resp, &id);

        let commit_payload = rpc_msg
            .as_ref()
            .filter(|m| m["id"] == id && (200..300).contains(&up_resp.status_code))
            .and_then(|m| extract_mcp_jsonrpc_response(m).1);

        if let Some(spec) = loaded_spec.as_ref() {
            match warm_kernel.with_kernel(|k| {
                protocol::post_commit_with_kernel_ex(
                    k,
                    &pctx.workspace,
                    spec,
                    Some(&session),
                    tool_name,
                    &arguments,
                    commit_payload.as_ref(),
                    protocol::CallContext {
                        channel: crate::protocol::Channel::Mcp,
                        tool_use_id: Some(&tool_use_id),
                        cwd: None,
                        agent_id: pctx.agent_id.as_deref(),
                        wait_approval_secs: None,
                        now_ts: None,
                        observe_mode: false,
                    },
                )
            }) {
                Ok(Some(outcome)) => {
                    if let Some(anchor) = outcome.context_anchor.as_deref() {
                        up_resp.body = inject_context_anchor_into_response(
                            &up_resp.headers,
                            &up_resp.body,
                            anchor,
                        );
                    }
                }
                other => {
                    let e = other
                        .err()
                        .unwrap_or_else(|| "Missing pre-check".to_string());
                    return json_error_response(502, "Execution receipt unresolved", &e);
                }
            }
        }
    }

    up_resp
}

// ---------------------------------------------------------------------------------------------
// Upstream HTTP/HTTPS Forwarding (Zero-Dependency: TcpStream for http://, curl for https://)
// ---------------------------------------------------------------------------------------------

pub fn resolve_upstream_target_url(upstream_base: &str, incoming_target: &str) -> String {
    let base = upstream_base.trim_end_matches('/');
    if incoming_target.is_empty() || incoming_target == "/" {
        return upstream_base.to_string();
    }
    // Extract base path (after scheme://authority)
    let after_scheme = base.find("://").map(|i| &base[i + 3..]).unwrap_or(base);
    let base_path = after_scheme
        .find('/')
        .map(|i| &after_scheme[i..])
        .unwrap_or("");
    if !base_path.is_empty() && incoming_target.starts_with(base_path) {
        let origin = &base[..base.len() - base_path.len()];
        format!("{origin}{incoming_target}")
    } else if base_path.is_empty() {
        format!("{base}{incoming_target}")
    } else {
        // Upstream already pinned to a specific endpoint (e.g. http://host:8000/mcp); keep it and append query if any
        if let Some(qidx) = incoming_target.find('?') {
            format!("{upstream_base}{}", &incoming_target[qidx..])
        } else {
            upstream_base.to_string()
        }
    }
}

fn collect_forward_headers(req: &HttpRequest, cfg: &HttpMcpConfig) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let extra_lower: Vec<String> = cfg
        .extra_headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();

    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "accept-encoding"
        ) {
            continue;
        }
        if extra_lower.contains(&kl) {
            continue;
        }
        out.push((k.clone(), v.clone()));
    }
    for (k, v) in &cfg.extra_headers {
        out.push((k.clone(), v.clone()));
    }
    if !out.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
        out.push((
            "Accept".into(),
            "application/json, text/event-stream".into(),
        ));
    }
    out
}

fn forward_to_upstream(
    req: &HttpRequest,
    body: &[u8],
    cfg: &HttpMcpConfig,
) -> Result<HttpResponse, String> {
    let target_url = resolve_upstream_target_url(&cfg.upstream_url, &req.target);
    let headers = collect_forward_headers(req, cfg);
    if target_url.starts_with("http://") {
        forward_plain_http(&req.method, &target_url, &headers, body)
    } else if target_url.starts_with("https://") {
        forward_via_curl(&req.method, &target_url, &headers, body)
    } else {
        Err(format!("unsupported upstream scheme in '{target_url}'"))
    }
}

pub(crate) fn post_jsonrpc_http(
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<HttpResponse, String> {
    if url.starts_with("http://") {
        forward_plain_http("POST", url, headers, body)
    } else if url.starts_with("https://") {
        forward_via_curl("POST", url, headers, body)
    } else {
        Err(format!(
            "unsupported upstream scheme in '{url}' (expected http:// or https://)"
        ))
    }
}

fn forward_plain_http(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<HttpResponse, String> {
    let rest = url.strip_prefix("http://").ok_or("expected http:// URL")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };

    let mut stream = TcpStream::connect(&addr)
        .map_err(|e| format!("failed connecting to upstream '{addr}': {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));

    let mut req_buf =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req_buf.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method.eq_ignore_ascii_case("POST") {
        req_buf.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req_buf.push_str("\r\n");

    stream
        .write_all(req_buf.as_bytes())
        .map_err(|e| format!("upstream write error: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("upstream body write error: {e}"))?;
    }
    let _ = stream.flush();

    let mut raw_resp = Vec::new();
    stream
        .read_to_end(&mut raw_resp)
        .map_err(|e| format!("upstream read error: {e}"))?;
    parse_raw_http_response(&raw_resp)
}

fn forward_via_curl(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<HttpResponse, String> {
    let mut cmd = crate::daemon::tool_command("curl");
    cmd.args(["-sS", "-i", "--http1.1", "--no-buffer", "-X", method]);
    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    if !body.is_empty() || method.eq_ignore_ascii_case("POST") {
        cmd.args(["--data-binary", "@-"]);
    }
    cmd.arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning curl for HTTPS upstream: {e}"))?;
    if !body.is_empty() || method.eq_ignore_ascii_case("POST") {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(body);
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("curl wait failed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "HTTPS upstream request failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    parse_raw_http_response(&output.stdout)
}

// ---------------------------------------------------------------------------------------------
// HTTP/1.1 Wire Parsing & SSE / Virtual Tool Injection Helpers
// ---------------------------------------------------------------------------------------------

pub fn read_http_request<R: Read>(stream: &mut R) -> Result<Option<HttpRequest>, String> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let n = reader
        .read_line(&mut req_line)
        .map_err(|e| format!("failed reading HTTP request line: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    let parts: Vec<&str> = req_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace()
        .collect();
    if parts.len() < 2 {
        return Err(format!("malformed HTTP request line: {req_line:?}"));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();

    let mut headers = HashMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading HTTP header: {e}"))?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl > 32 * 1024 * 1024 {
            return Err("HTTP body exceeds 32 MiB safety cap".to_string());
        }
        let mut buf = vec![0u8; cl];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("failed reading HTTP body ({cl} bytes): {e}"))?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut size_line = String::new();
    loop {
        size_line.clear();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("chunked read error: {e}"))?;
        if n == 0 {
            break;
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid chunk size '{hex_part}'"))?;
        if sz == 0 {
            // consume trailing CRLF / optional trailers
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        let mut chunk = vec![0u8; sz];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| format!("chunk payload read error: {e}"))?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

pub fn parse_raw_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    // Handle `HTTP/1.1 100 Continue\r\n\r\n` informational prelude cleanly!
    let mut slice = raw;
    loop {
        let Some(sep) = find_header_end(slice) else {
            return Err("upstream response missing HTTP header terminator".to_string());
        };
        let header_str = String::from_utf8_lossy(&slice[..sep.0]);
        let mut lines = header_str.lines();
        let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
        let mut sp = status_line.splitn(3, ' ');
        let _proto = sp.next();
        let code: u16 = sp.next().and_then(|c| c.parse().ok()).unwrap_or(502);
        let text = sp.next().unwrap_or("OK").trim().to_string();

        let body_slice = &slice[sep.1..];
        if code == 100 {
            slice = body_slice;
            continue;
        }

        let mut headers = Vec::new();
        let mut is_chunked = false;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                let key = k.trim().to_string();
                let val = v.trim().to_string();
                if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
                headers.push((key, val));
            }
        }

        let body = if is_chunked {
            let mut cur = std::io::Cursor::new(body_slice);
            read_chunked_body(&mut cur)?
        } else {
            body_slice.to_vec()
        };

        return Ok(HttpResponse {
            status_code: code,
            status_text: text,
            headers,
            body,
        });
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len().saturating_sub(3) {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
    }
    for i in 0..buf.len().saturating_sub(1) {
        if &buf[i..i + 2] == b"\n\n" {
            return Some((i, i + 2));
        }
    }
    None
}

pub(crate) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn write_http_response<W: Write>(stream: &mut W, resp: &HttpResponse) -> Result<(), String> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status_code, resp.status_text);
    for (k, v) in &resp.headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "content-length" | "transfer-encoding" | "connection"
        ) {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        resp.body.len()
    ));
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("client response head write error: {e}"))?;
    stream
        .write_all(&resp.body)
        .map_err(|e| format!("client response body write error: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("client response flush error: {e}"))
}

fn json_rpc_http_ok(val: &Value) -> HttpResponse {
    HttpResponse {
        status_code: 200,
        status_text: "OK".to_string(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

fn json_error_response(code: u16, status_text: &str, msg: &str) -> HttpResponse {
    HttpResponse {
        status_code: code,
        status_text: status_text.to_string(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: json!({"error": msg}).to_string().into_bytes(),
    }
}

/// Decode exactly one terminal JSON-RPC response for the outstanding id.
/// Progress messages may precede it. Conflicting receipts are unresolved.
pub fn extract_sse_jsonrpc_message(body: &[u8], want_id: Option<&Value>) -> Option<Value> {
    let text = std::str::from_utf8(body).ok()?;
    let mut current_data = Vec::new();
    let mut reply = None;
    for line in text.lines().chain(std::iter::once("")) {
        if let Some(data) = line.strip_prefix("data:") {
            current_data.push(data.trim_start_matches(' '));
        } else if line.is_empty() && !current_data.is_empty() {
            let v = crate::strict_json::parse(&current_data.join("\n")).ok()?;
            current_data.clear();
            if v.get("result").is_none() && v.get("error").is_none() {
                continue;
            }
            if want_id.is_some_and(|id| v.get("id") != Some(id)) || reply.is_some() {
                return None;
            }
            reply = Some(v);
        }
    }
    reply
}

/// Injects read-only `guard_status` & `guard_checklist` into an upstream `tools/list` response
/// (supporting both `application/json` and `text/event-stream` SSE payloads!).
pub fn inject_virtual_tools_into_response(headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let is_sse = header_value(headers, "content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);

    if !is_sse {
        let Ok(mut msg) = crate::strict_json::parse_bytes(body) else {
            return body.to_vec();
        };
        if inject_into_tools_list_val(&mut msg) {
            return serde_json::to_vec(&msg).unwrap_or_else(|_| body.to_vec());
        }
        return body.to_vec();
    }

    // SSE rewriting: rewrite any `data:` frame whose JSON contains `result.tools`
    let text = String::from_utf8_lossy(body);
    let mut out = String::with_capacity(text.len() + 512);
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            if let Ok(mut msg) = crate::strict_json::parse(rest.trim()) {
                if inject_into_tools_list_val(&mut msg) {
                    if let Ok(s) = serde_json::to_string(&msg) {
                        out.push_str("data: ");
                        out.push_str(&s);
                        out.push('\n');
                        continue;
                    }
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out.into_bytes()
}

/// Injects the Lean 4 `context_anchor` text block into an upstream `tools/call` response
/// (supporting both `application/json` and `text/event-stream` SSE payloads!).
pub fn inject_context_anchor_into_response(
    headers: &[(String, String)],
    body: &[u8],
    anchor: &str,
) -> Vec<u8> {
    let is_sse = header_value(headers, "content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);

    if !is_sse {
        let Ok(mut msg) = crate::strict_json::parse_bytes(body) else {
            return body.to_vec();
        };
        if append_context_anchor_to_mcp_result(&mut msg, anchor) {
            return serde_json::to_vec(&msg).unwrap_or_else(|_| body.to_vec());
        }
        return body.to_vec();
    }

    let text = String::from_utf8_lossy(body);
    let mut out = String::with_capacity(text.len() + anchor.len() + 64);
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            if let Ok(mut msg) = crate::strict_json::parse(rest.trim()) {
                if append_context_anchor_to_mcp_result(&mut msg, anchor) {
                    if let Ok(s) = serde_json::to_string(&msg) {
                        out.push_str("data: ");
                        out.push_str(&s);
                        out.push('\n');
                        continue;
                    }
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out.into_bytes()
}

fn inject_into_tools_list_val(msg: &mut Value) -> bool {
    let Some(tools) = msg
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(|t| t.as_array_mut())
    else {
        return false;
    };
    for vdef in virtual_guard_tool_defs_pub() {
        let vname = vdef["name"].as_str().unwrap_or("");
        if !tools.iter().any(|t| t["name"].as_str() == Some(vname)) {
            tools.push(vdef);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_post_and_chunked_body() {
        let raw = b"POST /mcp HTTP/1.1\r\nHost: localhost:8787\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"hello\":\"mcp\"}";
        let mut cur = std::io::Cursor::new(&raw[..]);
        let req = read_http_request(&mut cur).unwrap().unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/mcp");
        assert_eq!(req.body, b"{\"hello\":\"mcp\"}");

        let chunked = b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cur2 = std::io::Cursor::new(&chunked[..]);
        let req2 = read_http_request(&mut cur2).unwrap().unwrap();
        assert_eq!(req2.body, b"hello world");
    }

    #[test]
    fn extracts_jsonrpc_from_sse_stream_and_injects_virtual_tools() {
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"pageId: 42\"}]}}\n\n";
        let msg = extract_sse_jsonrpc_message(sse, Some(&json!(7))).unwrap();
        assert_eq!(msg["id"], 7);
        assert_eq!(msg["result"]["content"][0]["text"], "pageId: 42");

        let list_sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"new_page\"}]}}\n\n";
        let headers = vec![("Content-Type".into(), "text/event-stream".into())];
        let rewritten = inject_virtual_tools_into_response(&headers, list_sse);
        let s = String::from_utf8(rewritten).unwrap();
        assert!(s.contains("\"guard_status\""));
        assert!(s.contains("\"guard_checklist\""));
        assert!(s.contains("\"new_page\""));
    }

    #[test]
    fn rejects_ambiguous_or_unrelated_sse_receipts() {
        for text in [
            "data: {\"id\":9,\"result\":{}}\n\n",
            "data: {\"id\":7,\"result\":{\"ok\":false,\"ok\":true}}\n\n",
            "data: {\"id\":7,\"result\":{}}\n\ndata: {\"id\":7,\"error\":{}}\n",
            "data: {\"id\":7,\n\ndata: {\"id\":7,\"result\":{}}\n",
        ] {
            assert!(extract_sse_jsonrpc_message(text.as_bytes(), Some(&json!(7))).is_none());
        }
    }
    #[test]
    fn injects_context_anchor_into_json_and_sse_and_skips_errors() {
        let anchor = "[agents.lean State Anchor] opened pageId=7";
        // JSON success preserves structuredContent and appends anchor text block
        let ok_json = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "isError": false,
                "content": [{"type": "text", "text": "ok"}],
                "structuredContent": {"pageId": 7}
            }
        }))
        .unwrap();
        let json_hdrs = vec![("Content-Type".into(), "application/json".into())];
        let out_j: Value = serde_json::from_slice(&inject_context_anchor_into_response(
            &json_hdrs, &ok_json, anchor,
        ))
        .unwrap();
        assert_eq!(out_j["result"]["structuredContent"]["pageId"], 7);
        let content = out_j["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[1]["text"], anchor);

        // isError: true must NOT be rewritten
        let err_json = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "isError": true,
                "content": [{"type": "text", "text": "boom"}]
            }
        }))
        .unwrap();
        let out_e: Value = serde_json::from_slice(&inject_context_anchor_into_response(
            &json_hdrs, &err_json, anchor,
        ))
        .unwrap();
        assert_eq!(out_e["result"]["content"].as_array().unwrap().len(), 1);

        // SSE response rewrites data line cleanly
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"done\"}],\"structuredContent\":{\"ok\":true}}}\n\n";
        let sse_hdrs = vec![("Content-Type".into(), "text/event-stream".into())];
        let out_s = inject_context_anchor_into_response(&sse_hdrs, sse, anchor);
        let parsed = extract_sse_jsonrpc_message(&out_s, Some(&json!(3))).unwrap();
        assert_eq!(parsed["result"]["structuredContent"]["ok"], true);
        assert_eq!(parsed["result"]["content"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["result"]["content"][1]["text"], anchor);
    }

    #[test]
    fn resolves_upstream_urls_cleanly() {
        assert_eq!(
            resolve_upstream_target_url("http://127.0.0.1:9000/mcp", "/"),
            "http://127.0.0.1:9000/mcp"
        );
        assert_eq!(
            resolve_upstream_target_url("http://127.0.0.1:9000/mcp", "/mcp"),
            "http://127.0.0.1:9000/mcp"
        );
        assert_eq!(
            resolve_upstream_target_url("http://127.0.0.1:9000", "/v1/mcp"),
            "http://127.0.0.1:9000/v1/mcp"
        );
    }
}
