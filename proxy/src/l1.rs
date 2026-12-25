//! Translate locked audit records to the compiled Lean transition system.
//! Checks for external adapters may contribute evidence to a later dispatch,
//! but strict whole-session verification never invents their dispatch steps.
use super::*;

const VERSION: u64 = 1;

const PROFILE: &str = "AGENT_GUARD_L1_REFERENCE";

/// A host may require closed-world checking *before* any effect. The choice
/// is written to the signed policy header. A later client cannot unset it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Pin {
    reference: String,
    document: String,
}

/// An observer may log a policy denial only for an unpinned session. Never
/// turn a failed check into permission when a client restarts without PROFILE.
pub(crate) fn ensure_observable(workspace: &Path, session: Option<&str>) -> Result<(), String> {
    let (path, _lock) = open_log_locked(workspace, session)?;
    let entries = read_all_entries(&path)?;
    verify_chain(&path, &entries)?;
    if std::env::var_os(PROFILE).is_some()
        || entries
            .first()
            .map(pin_from_header)
            .transpose()?
            .flatten()
            .is_some()
    {
        return Err("Pinned L1 cannot run in observe mode".into());
    }
    Ok(())
}

fn recheck_document(spec: &ProtocolSpec, pin: &Pin) -> Result<(), String> {
    let md = std::fs::read(&spec.source).map_err(|e| format!("Missing L1 policy document: {e}"))?;
    if pin.document != spec.document_sha256 || sha256_hex(&md) != pin.document {
        return Err("Pinned L1 policy document changed before authorization".into());
    }
    Ok(())
}

pub(super) fn profile(
    spec: &ProtocolSpec,
    old: Option<&Pin>,
    fresh: bool,
) -> Result<Option<Pin>, String> {
    let desired = std::env::var_os(PROFILE)
        .map(|s| s.into_string().map_err(|_| "Invalid L1 reference"))
        .transpose()?
        // The supervisor owns this exact workspace. Project tests can start
        // independent sidecars in other workspaces without inheriting its pin.
        .or_else(|| {
            (crate::codex_exec::enabled()
                && std::env::var_os("AGENT_GUARD_EXPECT_POLICY_WORKSPACE")
                    .is_some_and(|root| spec.source.parent() == Some(Path::new(&root))))
            .then(|| "typed".to_owned())
        });
    let Some(reference) = desired
        .as_deref()
        .or_else(|| old.map(|p| p.reference.as_str()))
    else {
        return Ok(None);
    };
    if !matches!(reference, "typed" | "workspace" | "review") {
        return Err(format!("{PROFILE} must be typed, workspace or review"));
    }
    let pin = Pin {
        reference: reference.to_owned(),
        document: spec.document_sha256.clone(),
    };
    if !fresh && old != Some(&pin) {
        return Err("L1 reference or source document changed. Start a new signed session.".into());
    }
    if spec.observe_mode || crate::daemon::is_simulation() || load_signing_key(None)?.is_none() {
        return Err("A pinned L1 session requires signed enforcement".into());
    }
    recheck_document(spec, &pin)?;
    Ok(Some(pin))
}

pub(super) fn pin_from_header(e: &Value) -> Result<Option<Pin>, String> {
    let pin: Option<Pin> =
        serde_json::from_value(e["l1Pin"].clone()).map_err(|_| "Bad L1 policy binding")?;
    if let Some(p) = &pin
        && (e["documentSha256"] != p.document
            || !matches!(p.reference.as_str(), "typed" | "workspace" | "review"))
    {
        return Err("Inconsistent L1 policy pin".into());
    }
    Ok(pin)
}

pub(super) fn install(
    kernel: &mut KernelClient,
    spec: &ProtocolSpec,
    pin: &Pin,
    expanded: &[Value],
    fast: &Value,
) -> Result<(), String> {
    let reply = kernel.protocol_l1(&json!({"cmd":"protocolL1","reference":pin.reference,
        "source":{"presets":spec.presets,"rules":spec.raw_rules},
        "expanded":expanded,"history":[],"next":null}))?;
    check_response(&reply, 0, "free", fast, None)
}

fn is_reservation(e: &Value) -> bool {
    e["kind"] == "check"
        && (e["allow"] == true || e["observed"] == true)
        && e["call"]["tool"] != "$lifecycle:stop"
}

pub(super) fn dispatched(e: &Value) -> bool {
    e["l1"]["ticket"].is_u64()
}

fn identity(e: &Value, scope: &str, head: &str, seq: u64) -> String {
    sha256_hex(
        json!([
            VERSION,
            scope,
            head,
            seq,
            e["policyHash"],
            e["channel"],
            e["agent"],
            e["toolUseId"],
            e["requestHash"],
            e["call"]
        ])
        .to_string()
        .as_bytes(),
    )
}

fn request(e: &Value, serial: u64, binding: &str) -> Value {
    let principal = e["agent"]
        .as_str()
        .map_or_else(|| "anonymous".to_string(), |a| format!("agent:{a}"));
    json!({"op":"reserve","ticket":serial,"binding":binding,"channel":e["channel"],
           "principal":principal,"call":e["call"]})
}

fn transition(base: &Value, op: &str) -> Value {
    let mut next = base.clone();
    next["op"] = json!(op);
    if op == "dispatch" {
        next["now"] = base["call"]["ts"].clone();
    }
    next
}

fn receipt(base: &Value, event: &Value, unknown: bool) -> Result<Value, String> {
    if event["call"] != base["call"] {
        return Err("L1 receipt does not match the authorized call".into());
    }
    let mut next = transition(base, if unknown { "reconcile" } else { "receipt" });
    for key in ["ok", "out", "ts"] {
        next[key] = event[key].clone();
    }
    Ok(next)
}

/// Never load agent-supplied operations, facts, cached state or timestamps.
/// Validate the entire durable prefix while holding the existing session lock.
fn verified(path: &Path, snap: &ProtocolSnapshot) -> Result<Vec<Value>, String> {
    let entries = read_all_entries(path)?;
    if verify_chain(path, &entries)? != snap.last_hash || entries.len() as u64 != snap.seq {
        return Err("L1 audit head does not match the locked snapshot".into());
    }
    validate_runtime(&entries, &snap.runtime)?;
    let policy = entries
        .iter()
        .rev()
        .find(|e| e["kind"] == "policy")
        .ok_or("Missing L1 policy")?;
    if pin_from_header(policy)? != snap.l1_pin
        || policy["policyHash"] != snap.policy_hash
        || policy["rules"].as_array() != Some(&snap.expanded_rules)
    {
        return Err("L1 installed policy differs from the active expansion".into());
    }
    Ok(entries)
}

fn live_input(entries: &[Value], spec: &ProtocolSpec, snap: &ProtocolSnapshot) -> Value {
    let past: Vec<_> = entries
        .iter()
        .filter(|e| matches!(e["kind"].as_str(), Some("commit" | "signal")))
        .map(|e| &e["event"])
        .collect();
    let serial = entries.iter().filter(|e| is_reservation(e)).count();
    json!({"cmd":"protocolL1Live","reference":"typed",
        "source":{"presets":spec.presets,"rules":spec.raw_rules},
        "expanded":snap.expanded_rules,"past":past,"serial":serial,
        "history":[],"next":null})
}

/// Pinned actions always run from genesis. The unpinned compatibility mode
/// may contain external observations and only claims the local dispatch theorem.
fn input_for(
    entries: &[Value],
    spec: &ProtocolSpec,
    snap: &ProtocolSnapshot,
) -> Result<Value, String> {
    let Some(pin) = &snap.l1_pin else {
        return Ok(live_input(entries, spec, snap));
    };
    let (ops, serial) = transcript(entries)?;
    Ok(
        json!({"cmd":"protocolL1Session","records":entries,"reference":pin.reference,
        "source":{"presets":spec.presets,"rules":spec.raw_rules},"serial":serial,
        "expanded":snap.expanded_rules,"history":ops,"next":null}),
    )
}

/// Check the projected transcript for host facts, deferred reservations and
/// cancellations. This function cannot issue an action.
pub(super) fn passive(
    kernel: &mut KernelClient,
    spec: &ProtocolSpec,
    path: &Path,
    snap: &ProtocolSnapshot,
    mut record: Value,
    phase: &str,
) -> Result<(), String> {
    if snap.l1_pin.is_none() {
        return Ok(());
    }
    let mut entries = verified(path, snap)?;
    record["seq"] = json!(snap.seq + 1);
    record["traceScope"] = json!(trace_scope(path)?);
    record["prevHash"] = json!(snap.last_hash);
    entries.push(record);
    let input = input_for(&entries, spec, snap)?;
    let v = kernel.protocol_l1(&input)?;
    check_response(
        &v,
        input["serial"].as_u64().ok_or("Missing L1 serial")?,
        phase,
        &snap.fast_state,
        None,
    )
}

fn check_response(
    resp: &Value,
    serial: u64,
    phase: &str,
    fast: &Value,
    grant: Option<&str>,
) -> Result<(), String> {
    if resp["serial"] != serial
        || resp["phase"] != phase
        || resp["fastState"] != *fast
        || resp["issued"] != grant.is_some()
        || resp["binding"] != json!(grant)
    {
        return Err("L1 transition, request binding or replayed state mismatch".into());
    }
    Ok(())
}

pub(super) fn busy(snap: &ProtocolSnapshot, managed: bool) -> bool {
    snap.pending.iter().any(|p| managed || p.dispatched)
}

/// A check and its dispatch are one durable record. Only return a grant once
/// the caller has synced it. If the clock crosses a second during validation,
/// recompute at the new timestamp before any handoff.
pub(super) fn authorize(
    kernel: &mut KernelClient,
    spec: &ProtocolSpec,
    path: &Path,
    snap: &ProtocolSnapshot,
    check: &mut Value,
) -> Result<(), String> {
    if !snap.pending.is_empty() || check["allow"] != true {
        return Err("L1 dispatch requires an idle session and an allowed call".into());
    }
    let entries = verified(path, snap)?;
    if check["channel"] == "sdk" {
        let id = check["toolUseId"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("L1 SDK dispatch requires a fresh toolUseId")?;
        if entries
            .iter()
            .any(|e| is_reservation(e) && e["channel"] == "sdk" && e["toolUseId"] == id)
        {
            return Err("L1 SDK toolUseId was already used in this session".into());
        }
    }
    let mut input = input_for(&entries, spec, snap)?;
    let history_len = input["history"]
        .as_array()
        .ok_or("Missing L1 history")?
        .len();
    let serial = input["serial"].as_u64().ok_or("Missing L1 serial")? + 1;
    for _ in 0..3 {
        let now = now_secs();
        if now < check["call"]["ts"].as_u64().ok_or("Missing L1 clock")? {
            return Err("L1 clock moved backwards".into());
        }
        check["call"]["ts"] = json!(now);
        let id = identity(check, trace_scope(path)?, &snap.last_hash, snap.seq + 1);
        let reserve = request(check, serial, &id);
        let history = input["history"]
            .as_array_mut()
            .ok_or("Missing L1 history")?;
        history.truncate(history_len);
        history.push(reserve.clone());
        input["next"] = transition(&reserve, "dispatch");
        let resp = kernel.protocol_l1(&input)?;
        check_response(&resp, serial, "sent", &snap.fast_state, Some(&id))?;
        if let Some(pin) = &snap.l1_pin {
            recheck_document(spec, pin)?;
        }
        if now == now_secs() {
            check["l1"] = json!({"schema":VERSION,"ticket":serial,"binding":id});
            return Ok(());
        }
    }
    Err("L1 could not establish a fresh dispatch time".into())
}

/// Loss of the cache cannot convert a sent action back to a cancellable
/// reservation. Reconstruct the ticket from the original audit entry.
pub(super) fn settle(
    kernel: &mut KernelClient,
    spec: &ProtocolSpec,
    path: &Path,
    snap: &ProtocolSnapshot,
    pending: &PendingCheck,
    event: Option<&Value>,
) -> Result<(), String> {
    let entries = verified(path, snap)?;
    let index = pending
        .seq
        .checked_sub(1)
        .ok_or("Invalid L1 check sequence")? as usize;
    let check = entries.get(index).ok_or("Missing L1 dispatch")?;
    let tail = &entries[index + 1..];
    let unknown = tail
        .iter()
        .any(|e| e["kind"] == "inconclusive" && e["checkSeq"] == pending.seq);
    if tail.iter().any(|e| {
        is_reservation(e)
            || matches!(
                e["kind"].as_str(),
                Some("signal" | "commit" | "release" | "policy")
            )
    }) || pending.missing.is_some() != unknown
        || check["call"] != pending.call
        || check["channel"] != json!(pending.channel)
        || check["agent"] != json!(pending.agent_id)
        || check["toolUseId"] != json!(pending.tool_use_id)
        || check["requestHash"] != pending.request_hash
    {
        return Err("L1 receipt has a different identity or intervening action".into());
    }
    // In a pinned session the complete history already contains the
    // dispatch and any ambiguous outcome. Lean projects it independently.
    let live = snap.l1_pin.is_none();
    let prefix = if live { &entries[..index] } else { &entries };
    let mut input = input_for(prefix, spec, snap)?;
    let serial = input["serial"].as_u64().ok_or("Missing L1 serial")? + u64::from(live);
    let reserve = validated_request(check, serial)?;
    if live {
        let ops = input["history"]
            .as_array_mut()
            .ok_or("Missing L1 history")?;
        ops.push(reserve.clone());
        ops.push(transition(&reserve, "dispatch"));
        if unknown {
            ops.push(transition(&reserve, "ambiguous"));
        }
    }
    input["next"] = match event {
        Some(e) => receipt(&reserve, e, unknown)?,
        None if unknown => Value::Null, // A second inconclusive answer is a stutter.
        None => transition(&reserve, "ambiguous"),
    };
    let resp = kernel.protocol_l1(&input)?;
    check_response(
        &resp,
        serial,
        if event.is_some() { "free" } else { "unknown" },
        &snap.fast_state,
        None,
    )
}

fn validated_request(e: &Value, serial: u64) -> Result<Value, String> {
    let binding = identity(
        e,
        e["traceScope"].as_str().ok_or("Missing scope")?,
        e["prevHash"].as_str().ok_or("Missing head")?,
        e["seq"].as_u64().ok_or("Missing sequence")?,
    );
    if e["l1"] != json!({"schema":VERSION,"ticket":serial,"binding":binding})
        || e["allow"] != true
        || !matches!(
            e["channel"].as_str(),
            Some("exec" | "mcp" | "sdk" | "hook" | "patch")
        )
    {
        return Err("Missing or mismatched L1 dispatch record".into());
    }
    Ok(request(e, serial, &binding))
}

/// Repeated host Stop probes may only read the already verified result.
/// No second authorization or append is possible after a seal.
pub(super) fn sealed(
    kernel: &mut KernelClient,
    spec: &ProtocolSpec,
    path: &Path,
    snap: &ProtocolSnapshot,
) -> Result<bool, String> {
    if snap.l1_pin.is_none() || !read_last_jsonl_entry(path)?.is_some_and(|e| e["l1Sealed"] == true)
    {
        return Ok(false);
    }
    let input = input_for(&verified(path, snap)?, spec, snap)?;
    let v = kernel.protocol_l1(&input)?;
    check_response(
        &v,
        input["serial"].as_u64().ok_or("Missing L1 serial")?,
        "stopped",
        &snap.fast_state,
        None,
    )?;
    Ok(true)
}

pub(super) fn stop(
    kernel: &mut KernelClient,
    spec: &ProtocolSpec,
    path: &Path,
    snap: &ProtocolSnapshot,
    now: u64,
) -> Result<(), String> {
    if !snap.pending.is_empty() {
        return Err("L1 Stop requires all receipts".into());
    }
    let mut input = input_for(&verified(path, snap)?, spec, snap)?;
    input["next"] = json!({"op":"stop","now":now});
    let resp = kernel.protocol_l1(&input)?;
    check_response(
        &resp,
        input["serial"].as_u64().ok_or("Missing L1 serial")?,
        "stopped",
        &snap.fast_state,
        None,
    )
}

/// Only this projection can be used as evidence for a *whole* session.
/// The admissibility of every operation is decided again by Driver.recover.
/// Denied requests and non-final Stop probes cannot create evidence.
fn transcript(entries: &[Value]) -> Result<(Vec<Value>, u64), String> {
    let mut ops = Vec::new();
    let mut serial = 0;
    let mut open: Option<(&Value, Value, bool)> = None;
    let mut sdk_ids = HashSet::new();
    for (i, e) in entries.iter().enumerate() {
        let seq = i + 1;
        if !entries[0]["l1Pin"].is_null()
            && e["l1Stop"] == true
            && (seq != entries.len() || e["l1Sealed"] != true)
        {
            return Err("Pinned L1 Stop must seal the final prefix".into());
        }
        if e["observed"] == true
            || e["observeMode"] == true
            || e["simulation"] == true
            || e.get("inheritedFrom").is_some()
            || e["source"] == "host_hook"
        {
            return Err(format!(
                "seq={seq}: external or diagnostic evidence cannot certify L1"
            ));
        }
        match e["kind"].as_str() {
            Some("policy") if i == 0 => (),
            Some("rejection" | "check") if e["allow"] == false && e.get("l1").is_none() => (),
            Some("check") if e["allow"] == true && e["call"]["tool"] == "$lifecycle:stop" => {
                if e["l1Stop"] != true || open.is_some() || e.get("l1").is_some() {
                    return Err(format!("seq={seq}: missing L1 Stop authorization"));
                }
                // A Stop gate is a query. Only the authenticated end of this
                // particular prefix selects the terminal transition.
                if seq == entries.len() {
                    ops.push(json!({"op":"stop","now":e["call"]["ts"]}));
                }
            }
            Some("check") if is_reservation(e) => {
                if open.is_some() || e["policyHash"] != entries[0]["policyHash"] {
                    return Err(format!("seq={seq}: overlapping or unbound L1 reservation"));
                }
                serial += 1;
                let req = if e.get("l1").is_some() {
                    let req = validated_request(e, serial)?;
                    if e["channel"] == "sdk"
                        && e["toolUseId"]
                            .as_str()
                            .is_none_or(|id| id.trim().is_empty() || !sdk_ids.insert(id))
                    {
                        return Err(format!("seq={seq}: invalid or reused SDK identity"));
                    }
                    ops.push(req.clone());
                    ops.push(transition(&req, "dispatch"));
                    req
                } else {
                    // A legacy preCheck may be cancelled. There is deliberately
                    // no way to promote its post-hoc receipt to a dispatch.
                    let digest = e["requestHash"]
                        .as_str()
                        .ok_or("Missing reservation digest")?;
                    let req = request(e, serial, digest);
                    ops.push(req.clone());
                    req
                };
                open = Some((e, req, false));
            }
            Some("commit" | "inconclusive" | "release") => {
                let (check, base, unknown) =
                    open.take().ok_or("L1 receipt without a reservation")?;
                if e["checkSeq"] != check["seq"]
                    || e["requestHash"] != check["requestHash"]
                    || e["toolUseId"] != check["toolUseId"]
                    || e["agent"] != check["agent"]
                    || (e["kind"] != "inconclusive" && e["channel"] != check["channel"])
                {
                    return Err(format!("seq={seq}: L1 receipt identity mismatch"));
                }
                if e["kind"] == "release" {
                    ops.push(transition(&base, "release"));
                } else if !dispatched(check) {
                    return Err(format!("seq={seq}: external receipt without L1 dispatch"));
                } else if e["kind"] == "inconclusive" {
                    if !unknown {
                        ops.push(transition(&base, "ambiguous"));
                    }
                    open = Some((check, base, true));
                } else {
                    ops.push(receipt(&base, &e["event"], unknown)?);
                }
            }
            Some("signal") => {
                let mut fact = e["event"].clone();
                if !fact.is_object()
                    || fact["ok"] != true
                    || e["policyHash"] != entries[0]["policyHash"]
                {
                    return Err(format!("seq={seq}: invalid L1 fact"));
                }
                fact["op"] = json!("fact");
                ops.push(fact);
            }
            _ => return Err(format!("seq={seq}: unexpected L1 record or changed policy")),
        }
    }
    Ok((ops, serial))
}

fn project(
    kernel: &mut KernelClient,
    spec: &ProtocolSpec,
    entries: &[Value],
    reference: &str,
    require_seal: bool,
) -> Result<Value, String> {
    let policy = entries.first().ok_or("No session to inspect")?;
    if policy["kind"] != "policy"
        || policy["policyHash"] != spec.hash
        || policy["runtime"] != json!(kernel.engine)
        || policy["definitions"].as_array() != Some(&spec.raw_rules)
        || policy["presets"] != json!(spec.presets)
        || spec.observe_mode
        || crate::daemon::is_simulation()
    {
        return Err("L1 requires the original policy, engine and enforcement session".into());
    }
    let pin = pin_from_header(policy)?;
    if let Some(p) = &pin
        && (spec.document_sha256 != p.document
            || (reference != "typed" && reference != p.reference && p.reference != "typed"))
    {
        return Err("The requested L1 reference differs from the signed session".into());
    }
    let reference = if reference == "typed" {
        pin.as_ref().map_or(reference, |p| p.reference.as_str())
    } else {
        reference
    };
    let (ops, serial) = transcript(entries)?;
    if let Some(pin) = &pin {
        recheck_document(spec, pin)?;
    }
    let last = entries.last().ok_or("Missing head")?;
    let version = json!({"head":last["hash"],"session":sha256_hex(policy["traceScope"].to_string().as_bytes()),
        "policy":spec.hash,"engine":sha256_hex(policy["runtime"].to_string().as_bytes())});
    // Certification checks the header pin, canonical Stop row and exact
    // stopped state inside Lean, independently of the Rust audit report.
    let cmd = if require_seal {
        "protocolL1Sealed"
    } else {
        "protocolL1Audit"
    };
    let view = kernel.protocol_l1(&json!({"cmd":cmd,"records":entries,"reference":reference,
        "source":{"presets":spec.presets,"rules":spec.raw_rules},"version":version,
        "expanded":policy["rules"],"history":ops,"next":null}))?;
    // Enforce the one-way interface at both ends, including the exact set
    // of keys. Never forward a cache, ticket, request or tool response.
    let rules: Vec<_> = policy["rules"]
        .as_array()
        .ok_or("Missing L1 rules")?
        .iter()
        .map(|r| &r["id"])
        .collect();
    if !matches!(
        view["phase"].as_str(),
        Some("free" | "held" | "sent" | "unknown" | "stopped")
    ) || view
        != json!({"ok":true,"schema":VERSION,"phase":view["phase"],"serial":serial,
            "rules":rules,"version":version})
    {
        return Err("Unexpected output on read-only L1 replay".into());
    }
    Ok(view)
}

/// Read-only: do not create a session, rebuild caches or activate a new policy.
pub(super) fn inspect(
    kernel: &mut KernelClient,
    workspace: &Path,
    spec: &ProtocolSpec,
    session: Option<&str>,
) -> Result<Value, String> {
    let path = log_path(workspace, session)?;
    if !path.is_file() {
        return Err("No recorded L1 session".into());
    }
    let _lock = FlockGuard::acquire(&path.with_extension("lock"))?;
    let entries = read_all_entries(&path)?;
    verify_chain(&path, &entries)?;
    validate_runtime(&entries, &kernel.engine)?;
    project(kernel, spec, &entries, "typed", false)
}

/// Called only after signed, policy-pinned replay of the same chain head.
pub(crate) fn certify(
    path: &Path,
    kernel_bin: &Path,
    spec: &ProtocolSpec,
    verified_head: &str,
    reference: &str,
    require_seal: bool,
    signing_key: &[u8],
) -> Result<Value, String> {
    let mut kernel = KernelClient::spawn_raw(kernel_bin)?;
    let _lock = FlockGuard::acquire(&path.with_extension("lock"))?;
    let entries = read_all_entries(path)?;
    if verify_chain(path, &entries)? != verified_head {
        return Err("The session changed during L1 verification".into());
    }
    validate_runtime_with_key(&entries, &kernel.engine, Some(signing_key))?;
    let view = project(&mut kernel, spec, &entries, reference, require_seal)?;
    if view["phase"] != "stopped" {
        return Err("L1 verification requires an accepted final Stop".into());
    }
    Ok(view)
}
