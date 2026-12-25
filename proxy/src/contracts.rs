//! Policy-level schemas and metarules. No implicit success, type conversion or
//! wildcard for tools whose effects have been explicitly declared.
use super::*;
#[path = "field_scope.rs"]
mod field_scope;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolContract {
    pub version: String,
    pub effect: String,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub success: String,
    pub source: Option<String>,
    pub input_types: BTreeMap<String, String>,
    pub output_types: BTreeMap<String, String>,
    pub success_when: Option<Value>,
}

fn field(item: &RawItem, key: &str) -> Result<String, String> {
    item_get(item, key)
        .map(|(_, _, v)| unquote(v))
        .ok_or_else(|| format!("line {}: missing '{key}'", item[0].0))
}

fn list(item: &RawItem, key: &str) -> Result<Vec<String>, String> {
    let Some((ln, _, raw)) = item_get(item, key) else {
        return Ok(vec![]);
    };
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if inner.trim().is_empty()
        && matches!(key, "inputs" | "outputs")
        && raw.starts_with('[')
        && raw.ends_with(']')
    {
        return Ok(vec![]);
    }
    let entries: Vec<_> = inner.split(',').map(unquote).collect();
    if entries
        .iter()
        .any(|s| s.is_empty() || s.contains(['*', '[', ']']) || s.chars().any(char::is_whitespace))
        || raw.starts_with('[') != raw.ends_with(']')
        || entries.iter().collect::<HashSet<_>>().len() != entries.len()
    {
        return Err(format!(
            "line {ln}: expected distinct literal names in '{key}'"
        ));
    }
    Ok(entries)
}

fn check_keys(item: &RawItem, allowed: &[&str]) -> Result<(), String> {
    for (ln, k, _) in item {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("line {ln}: unexpected field '{k}'"));
        }
    }
    Ok(())
}

fn type_map(
    item: &RawItem,
    key: &str,
    required: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let mut result = BTreeMap::new();
    for pair in list(item, key)? {
        let (name, ty) = pair
            .split_once(':')
            .ok_or_else(|| format!("Expected field:type in {key}"))?;
        if !required.iter().any(|k| k == name)
            || !matches!(ty, "string" | "int" | "bool" | "id")
            || (name.ends_with("Id") && ty == "bool")
            || result.insert(name.to_owned(), ty.to_owned()).is_some()
        {
            return Err(format!(
                "line {}: invalid or duplicate type '{pair}' in {key}",
                item[0].0
            ));
        }
    }
    Ok(result)
}

pub(super) fn parse_contract(
    item: &RawItem,
    workspace: &Path,
    aliases: &BTreeMap<String, String>,
) -> Result<(String, ToolContract), String> {
    check_keys(
        item,
        &[
            "tool",
            "version",
            "effect",
            "inputs",
            "outputs",
            "success",
            "source",
            "input_types",
            "output_types",
            "success_when",
        ],
    )?;
    let raw = field(item, "tool")?;
    let tool = normalize_tool_name(&raw, aliases);
    let version = field(item, "version")?;
    let effect = field(item, "effect")?;
    let success = field(item, "success")?;
    let source = item_get(item, "source").map(|(_, _, s)| unquote(s));
    if tool.is_empty()
        || version.trim().is_empty()
        || source.as_ref().is_some_and(|s| s.trim().is_empty())
        || raw.contains(['*', ','])
        || is_forged_host_tool(&raw, &tool)
        || !matches!(effect.as_str(), "read" | "write" | "external" | "evidence")
        || !matches!(success.as_str(), "ok" | "success" | "exit_code" | "mcp")
    {
        return Err(format!(
            "line {}: invalid tool, effect or success indicator",
            item[0].0
        ));
    }
    let inputs = list(item, "inputs")?;
    let outputs = list(item, "outputs")?;
    let input_types = type_map(item, "input_types", &inputs)?;
    let output_types = type_map(item, "output_types", &outputs)?;
    let success_when = item_get(item, "success_when")
        .map(|(ln, _, raw)| parse_pred_expr(raw, workspace, *ln))
        .transpose()?;
    if effect == "evidence" && outputs.is_empty() || effect == "external" && outputs.is_empty() {
        return Err(format!(
            "line {}: {effect} requires receipt outputs",
            item[0].0
        ));
    }
    Ok((
        tool,
        ToolContract {
            version,
            effect,
            inputs,
            outputs,
            success,
            source,
            input_types,
            output_types,
            success_when,
        },
    ))
}

pub(super) fn parse_meta(
    item: &RawItem,
    workspace: &Path,
    aliases: &BTreeMap<String, String>,
    contracts: &BTreeMap<String, ToolContract>,
) -> Result<Value, String> {
    let ln = item[0].0;
    let id = field(item, "meta")?;
    let kind = field(item, "require_kind")?;
    let mut keys = vec!["meta", "for_tools", "for_effect", "require_kind"];
    match kind.as_str() {
        "requireSince" => keys.extend([
            "evidence",
            "where",
            "consume_once",
            "max_age_secs",
            "require_when",
        ]),
        "obligate" => keys.extend(["evidence", "where", "require_when"]),
        "forbidAfter" => keys.extend([
            "evidence",
            "where",
            "require_when",
            "allow_clear_by",
            "clear_field",
        ]),
        "limit" => keys.push("ceiling"),
        "workflow" => keys.extend(["in_state", "witness"]),
        "deny" => (),
        _ => return Err(format!("line {ln}: unsupported require_kind '{kind}'")),
    }
    check_keys(item, &keys)?;
    let mut targets: Vec<_> = list(item, "for_tools")?
        .iter()
        .map(|t| normalize_tool_name(t, aliases))
        .collect();
    if let Some((_, _, group)) = item_get(item, "for_effect") {
        if !targets.is_empty() {
            return Err(format!("line {ln}: choose for_effect or for_tools"));
        }
        targets = contracts
            .iter()
            .filter(|(_, c)| c.effect == unquote(group))
            .map(|(t, _)| t.clone())
            .collect();
    }
    if targets.is_empty() {
        return Err(format!("line {ln}: meta '{id}' has no matching targets"));
    }
    let effect = item_get(item, "for_effect")
        .map(|(_, _, s)| unquote(s))
        .unwrap_or_default();
    let evidence: Vec<_> = list(item, "evidence")?
        .iter()
        .map(|t| normalize_tool_name(t, aliases))
        .collect();
    let allowed_clears = list(item, "allow_clear_by")?;
    if allowed_clears
        .iter()
        .any(|s| !s.starts_with("$host:") || s == "$host:")
    {
        return Err(format!(
            "line {ln}: allow_clear_by requires explicit trusted $host: signals"
        ));
    }
    let state = item_get(item, "in_state").map(|(_, _, s)| unquote(s));
    let witness = item_get(item, "witness")
        .map(|(line, _, v)| {
            let mut events: Vec<Value> = crate::strict_json::parse(v)
                .and_then(serde_json::from_value)
                .map_err(|e| {
                    format!("line {line}: expected a JSON array of events in witness: {e}")
                })?;
            for e in &mut events {
                let name = e["call"]["tool"]
                    .as_str()
                    .ok_or_else(|| format!("line {line}: witness requires call.tool"))?;
                e["call"]["tool"] = json!(normalize_tool_name(name, aliases));
            }
            Ok::<_, String>(events)
        })
        .transpose()?;
    let inv = item_get(item, "clear_field").map(|(n, _, v)| (*n, v.as_str()));
    if inv.is_some() && (allowed_clears.is_empty() || item_get(item, "where").is_none()) {
        return Err(format!(
            "line {ln}: clear_field requires allow_clear_by and where"
        ));
    }
    let bind = match item_get(item, "where") {
        Some((line, _, v)) => parse_composite_binding_clauses(v, *line, kind == "obligate", inv)?
            .ok_or_else(|| format!("line {line}: expected field bindings"))?,
        None => Value::Null,
    };
    let pred = match item_get(item, "require_when") {
        Some((line, _, v)) => parse_pred_expr(v, workspace, *line)?,
        None => Value::Null,
    };
    let nat = |k| {
        item_get(item, k)
            .map(|(n, _, v)| {
                v.parse::<u64>()
                    .map_err(|_| format!("line {n}: invalid {k}"))
            })
            .transpose()
    };
    Ok(
        json!({"kind":"meta","id":id,"targets":targets,"forEffect":effect,"requiresKind":kind,"evidence":evidence,
        "bind":bind,"evidencePred":pred,"consumeOnce":field(item,"consume_once").as_deref()==Ok("true"),
        "allowedClears":allowed_clears,"inState":state,"witness":witness,
        "maxAge":nat("max_age_secs")?,"ceiling":nat("ceiling")?}),
    )
}

fn present(v: Option<&Value>) -> bool {
    v.is_some_and(|x| {
        x.is_boolean()
            || x.is_i64()
            || x.is_u64()
            || x.as_str().is_some_and(|s| !s.trim().is_empty())
    })
}

/// Derive the implicit inventory only from literal tool names in actual patterns.
/// Globs may constrain a tool but never register unknown future tools.
fn mentioned(v: &Value, tool: &str) -> bool {
    match v {
        Value::Object(m) => {
            m.get("tools")
                .and_then(Value::as_array)
                .is_some_and(|ts| ts.iter().any(|t| t == tool))
                || m.values().any(|x| mentioned(x, tool))
        }
        Value::Array(a) => a.iter().any(|x| mentioned(x, tool)),
        _ => false,
    }
}

// A single guard decision cannot witness all the files in a directory,
// a revision or a diff. Do not silently downgrade a user's Read predicate
// into a Bash-only check for these commands.
fn bulk_read_error(spec: &ProtocolSpec) -> Option<String> {
    let per_file = !spec.contracts.is_empty()
        || spec.raw_rules.iter().any(field_scope::covers_read)
        || spec
            .presets
            .iter()
            .any(|p| matches!(p.as_str(), "net/secret-taint" | "coding/strict-pack"));
    per_file.then(|| "This policy checks paths individually. Use git diff --stat for a summary or rg --files to list candidates and search one regular file per invocation.".to_owned())
}

pub(super) fn shell_error(
    spec: &ProtocolSpec,
    tool: &str,
    input: &Value,
    base: &Path,
    workspace: &Path,
) -> Option<String> {
    if !matches!(
        tool,
        "Bash"
            | "Shell"
            | "Terminal"
            | "bash"
            | "run_command"
            | "exec_command"
            | "shell"
            | "shell_command"
    ) {
        return None;
    }
    let Some(cmd) = input["command"].as_str().filter(|s| !s.trim().is_empty()) else {
        return Some("Shell calls require a single command".to_owned());
    };
    if input.get("cmd").is_some() || input.get("script").is_some() {
        return Some("Conflicting command fields".to_owned());
    }
    match crate::hook::classify_shell_for_protocol(
        cmd,
        base,
        workspace,
        &spec.effective_safe_commands(),
        !spec.allow_raw_shell,
    ) {
        Ok((name, _)) if name == "Bash" => {
            if crate::safe_exec::shell_bulk_read(cmd, base) {
                bulk_read_error(spec)
            } else {
                None
            }
        }
        Ok((name, _)) => Some(format!(
            "Use the guarded {name} action or agents-lean exec for this command"
        )),
        Err(reason) => Some(reason),
    }
}

// Raw JSON must have exactly one interpretation as predicate fields.
// In a closed inventory an unprojected array/null/float is not an implicit
// option. Reject it before the tool call instead of omitting it from Lean.
fn field_shape(input: &Value, closed: bool, depth: usize) -> bool {
    match input {
        Value::Object(o) => {
            (depth == 0 || !closed || !o.is_empty())
                && o.iter().all(|(k, v)| {
                    !k.is_empty() && !k.contains('.') && field_shape(v, closed, depth + 1)
                })
        }
        other => !closed || crate::adapters::to_protocol_scalar(other).is_some(),
    }
}

fn lookup_field<'a>(body: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(body, |v, key| v.get(key))
}

pub(super) fn input_error(
    spec: &ProtocolSpec,
    rules: &[Value],
    raw: &str,
    input: &Value,
    call: &Value,
) -> Option<String> {
    let tool = call["tool"].as_str().unwrap_or("");
    let args = &call["args"];
    if input.get("codexInspection").is_some() && input.get("codexCommandHash").is_some() {
        // A grouped query represents ONE shell invocation. Never combine
        // access predicates, counters or evidence consumers. The built-in
        // read-before-edit is positive evidence only. Credited paths must
        // each have a host-confirmed read bound to the command output.
        let affects =
            |rule: &Value| field_scope::covers_read(rule) || field_scope::covers(rule, "Bash");
        if raw != "Read"
            || tool != "Read"
            || !spec.adapter.aliases.is_empty()
            || !spec.adapter.extractors.is_empty()
            || !spec.contracts.is_empty()
            || spec.raw_rules.iter().any(affects)
            || rules
                .iter()
                .any(|r| r["id"] != "coding:read-before-edit" && affects(r))
        {
            return Some("Policy requires individual inspection receipts".into());
        }
    }
    if input.get("bulk_read").and_then(Value::as_bool) == Some(true)
        && matches!(tool, "Read" | "Bash")
        && let Some(reason) = bulk_read_error(spec)
    {
        return Some(reason);
    }
    if tool.is_empty() || raw == "<missing>" || !input.is_object() {
        return Some("A named tool and an argument object are required".into());
    }
    if let Some(fields) = args.as_object()
        && let Some(reason) = field_scope::error(spec, tool, "arg", input, fields)
    {
        return Some(reason);
    }
    if let Some(raw_args) = input.as_object() {
        if !field_shape(input, spec.contracts.contains_key(tool), 0) {
            return Some("Ambiguous nested input fields or unsupported contract values".into());
        }
        if spec.contracts.contains_key(tool) && raw_args.contains_key("file_exists") {
            return Some("file_exists is host-derived".into());
        }
        if matches!(tool, "Read" | "Write" | "Edit" | "MultiEdit" | "Delete")
            && crate::adapters::PATH_KEYS
                .iter()
                .filter(|k| raw_args.contains_key(**k))
                .count()
                != 1
        {
            return Some("File actions require exactly one path".into());
        }
        if tool == "git_push"
            && (args["branch"].as_str().is_none_or(|s| s.trim().is_empty())
                || raw_args
                    .get("force")
                    .is_some_and(|force| !force.is_boolean()))
        {
            return Some("Push requires a branch and a boolean force flag if present".into());
        }
        if matches!(tool, "WebFetch" | "http_request" | "fetch" | "http_fetch")
            && raw_args.contains_key("url")
            && !args["host"].is_string()
        {
            return Some("Malformed URL or unsupported network scheme".into());
        }
        if raw_args.get("url").is_some() && raw_args.get("host").is_some_and(|h| h != &args["host"])
        {
            return Some("Host conflicts with URL authority".into());
        }
        if args.get("pageId").is_some()
            && ["tabId", "tab_id", "page_id", "index"]
                .iter()
                .any(|k| raw_args.get(*k).is_some_and(|id| id != &args["pageId"]))
        {
            return Some("Conflicting page identifiers".into());
        }
    }
    if let Some(contract) = spec.contracts.get(tool) {
        if contract.source.as_deref().is_some_and(|s| s != raw) {
            return Some(format!("Expected registered source for '{tool}'"));
        }
        if let Some(k) = contract.inputs.iter().find(|k| !present(args.get(*k))) {
            return Some(format!(
                "Missing required input '{k}' for {tool}@{}",
                contract.version
            ));
        }
    } else if !spec.contracts.is_empty()
        || !(matches!(
            tool,
            "Read"
                | "Write"
                | "Edit"
                | "MultiEdit"
                | "Delete"
                | "Bash"
                | "LS"
                | "Grep"
                | "Glob"
                | "git_push"
                | "WebFetch"
                | "WebSearch"
                | "http_request"
                | "list_pages"
                | "browser_tabs"
        ) || rules.iter().any(|r| mentioned(r, tool))
            || spec.adapter.aliases.values().any(|t| t == tool)
            || spec.adapter.extractors.iter().any(|e| e.tool == tool))
    {
        return Some(format!(
            "Unregistered tool '{tool}'. Declare a versioned tool contract."
        ));
    }
    if matches!(tool, "Read" | "Write" | "Edit" | "MultiEdit" | "Delete")
        && !present(args.get("path"))
    {
        return Some(format!("Missing canonical path for '{tool}'"));
    }
    if tool == "browser_tabs" && !matches!(args["action"].as_str(), Some("list")) {
        return Some("Unclassified browser action".into());
    }
    if spec.presets.iter().any(|s| s == "work/verifier-gate")
        && matches!(tool, "verify_quality" | "publish" | "deploy" | "release")
        && ["doc", "version"]
            .iter()
            .any(|k| !present(args.get(*k)) || args[*k].is_boolean())
    {
        return Some("Review and publication require non-empty doc and version".into());
    }
    None
}

pub(super) enum Receipt {
    Success,
    Failure,
    Missing(String),
}

pub(super) fn receipt(
    spec: &ProtocolSpec,
    tool: &str,
    args: &Value,
    response: Option<&Value>,
    out: &Map<String, Value>,
) -> Receipt {
    let Some(v) = response else {
        return Receipt::Missing("response".into());
    };
    if crate::adapters::response_failed(v) {
        return Receipt::Failure;
    }
    if !response_succeeded(Some(v)) {
        return Receipt::Missing("explicit success or failure".into());
    }
    if let Some(reason) = field_scope::error(spec, tool, "out", v, out) {
        return Receipt::Missing(reason);
    }
    let body = v.get("structuredContent").unwrap_or(v);
    if body
        .get("status")
        .is_some_and(|s| !matches!(s.as_str(), Some("ok" | "success" | "completed" | "done")))
        || ["ok", "success", "isError", "is_error"]
            .iter()
            .any(|k| body.get(*k).is_some_and(|v| !v.is_boolean()))
    {
        return Receipt::Missing("terminal status".into());
    }
    let mut identities = match tool {
        "verify_quality" | "publish" | "deploy" | "release" => vec!["doc", "version"],
        "send_email" => vec!["draftId"],
        _ => vec![],
    };
    if let Some(contract) = spec.contracts.get(tool) {
        identities.extend(
            contract
                .inputs
                .iter()
                .filter(|k| contract.outputs.contains(k))
                .map(String::as_str),
        );
    }
    for key in identities {
        if args
            .get(key)
            .zip(out.get(key))
            .is_some_and(|(expected, actual)| expected != actual)
        {
            return Receipt::Missing(format!("matching {key}"));
        }
    }
    if let Some(contract) = spec.contracts.get(tool) {
        let obj = body;
        let confirmed = match contract.success.as_str() {
            "exit_code" => obj["exit_code"].as_i64() == Some(0),
            "mcp" => {
                v["isError"] == false
                    && (v["content"].is_array() || v["structuredContent"].is_object())
            }
            k => obj[k] == true,
        };
        if !confirmed {
            return Receipt::Missing(contract.success.clone());
        }
        for key in &contract.outputs {
            // A structured receipt is authoritative. Narrative text is not
            // allowed to complete or override a missing structured verdict.
            let explicit = spec
                .adapter
                .extractors
                .iter()
                .any(|e| (e.tool == tool || e.tool == "*") && e.out == *key);
            if !explicit
                && (lookup_field(body, key).is_none() || lookup_field(body, key) != out.get(key))
            {
                return Receipt::Missing(key.clone());
            }
            if v.get(key)
                .is_some_and(|a| body.get(key).is_some_and(|b| a != b))
                || !present(out.get(key))
                || (key.ends_with("Id") && out[key].is_boolean())
            {
                return Receipt::Missing(key.clone());
            }
        }
    }
    if matches!(tool, "new_page" | "browser_new_tab")
        && !out
            .get("pageId")
            .is_some_and(|p| p.is_u64() || p.as_str().is_some_and(|s| !s.trim().is_empty()))
    {
        return Receipt::Missing("pageId".into());
    }
    if tool == "create_draft" && (!present(out.get("draftId")) || out["draftId"].is_boolean()) {
        return Receipt::Missing("draftId".into());
    }
    if tool == "verify_quality"
        && !matches!(
            out.get("verdict").and_then(Value::as_str),
            Some("pass" | "fail")
        )
    {
        return Receipt::Missing("verdict".into());
    }
    Receipt::Success
}

pub(super) fn parse_clause(item: &RawItem) -> Result<Value, String> {
    check_keys(
        item,
        &["clause", "intent", "facts", "rule", "positive", "negative"],
    )?;
    let case = |key| -> Result<Value, String> {
        let v: Value = crate::strict_json::parse(&field(item, key)?)
            .map_err(|e| format!("line {}: invalid {key} example: {e}", item[0].0))?;
        if !v["history"].is_array() || !v["call"]["tool"].is_string() {
            return Err(format!(
                "line {}: {key} requires history and call",
                item[0].0
            ));
        }
        Ok(v)
    };
    Ok(
        json!({"kind":"clause","id":field(item,"clause")?,"intent":field(item,"intent")?,
        "facts":list(item,"facts")?,"ruleId":field(item,"rule")?,
        "positive":case("positive")?,"negative":case("negative")?}),
    )
}

#[cfg(test)]
mod inspection_tests {
    use super::*;
    #[test]
    fn grouped_reads_never_collapse_user_rules() {
        let ws = std::env::current_dir().unwrap().canonicalize().unwrap();
        let cmd = "cat src/main.rs Cargo.toml";
        let mut input = crate::read_group::project(cmd, &ws, &ws).unwrap();
        input["codexCommandHash"] = json!(sha256_hex(cmd.as_bytes()));
        let validate = |body: &str| {
            let doc = format!("```agent-protocol\n{body}\n```\n");
            let spec = compile_protocol_md(&doc, &ws, &ws.join("AGENT-PROTOCOL.md"))
                .unwrap()
                .unwrap();
            let call =
                crate::adapters::build_canonical_call("Read", &input, &ws, &ws, &spec.adapter);
            input_error(&spec, &spec.raw_rules, "Read", &input, &call)
        };
        assert_eq!(validate("presets: [coding/read-before-edit]"), None);
        for body in [
            "- id: classified\n  deny: Read\n  when: arg.path == \"src/main.rs\"",
            "- id: glob\n  deny: R*d",
            "- id: anything\n  deny: *",
            "- id: cap\n  limit: Bash\n  max: 1",
            "- id: perfile\n  limit: Read\n  max: 1",
            "- id: preview\n  before: confirmation\n  require: Read",
            "- id: perfile\n  limit: Read\n  max: 1\n- meta: reduced\n  for_tools: Read\n  require_kind: limit\n  ceiling: 1",
            "alias: view -> Read\n- id: frozen\n  deny: Delete",
            "presets: [net/secret-taint]",
            "presets: [coding/strict-pack]",
        ] {
            assert!(validate(body).is_some(), "{body}");
        }
    }
}
