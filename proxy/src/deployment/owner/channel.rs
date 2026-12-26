//! Single-use OS-authenticated ingress. The private control pipe supplies
//! only a freshly spawned PID. No control messages are read from the guest.
use super::super::ledger::{
    self,
    client::{FrameRead, LineReader, peer_identity, verify_peer},
};
use super::*;
use std::io::{self, Write};
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::{
    fs::PermissionsExt,
    net::{UnixListener, UnixStream},
};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    id: u64,
    revision: usize,
    action: Value,
}

struct Connection {
    identity: String,
    port: usize,
    minimum: u64,
    pid: u32,
    parent: u32,
    bootstrap: u32,
    helpers: Option<(u32, u32)>,
    role: String,
}

impl Connection {
    fn bind(&self, owner: &Owner<'_>, client: &UnixStream) -> Result<()> {
        verify_peer(client.as_raw_fd(), self.pid)?;
        if owner.inst.launcher.is_some() {
            platform::immutable(owner)?;
        }
        let controls = owner.controls();
        let paths: Vec<_> = controls.iter().map(PathBuf::as_path).collect();
        ensure(
            platform::parent()? == self.bootstrap,
            "lost operator handoff",
        )?;
        platform::child(self.parent, self.bootstrap)?;
        owner
            .inst
            .bind("host_process", self.bootstrap, false, &paths)?;
        if let Some((app, model)) = self.helpers {
            platform::child(app, self.bootstrap)?;
            platform::child(model, self.bootstrap)?;
            confined_image(app, owner.inst.path("codex")?, false, &paths)?;
            confined_image(model, owner.inst.path("runner")?, false, &paths)?;
        }
        let gui = self.role == "sublime";
        if gui {
            platform::child(self.pid, self.parent)?;
            owner.inst.bind("sublime", self.parent, true, &paths)?;
        } else {
            ensure(self.pid == self.parent, "wrong ingress process")?;
        }
        let name = match self.role.as_str() {
            "sublime" => "plugin_host",
            "vim" => "vim",
            "adapter" => "python_process",
            _ => return Err("unknown ingress role".into()),
        };
        owner.inst.bind(name, self.pid, gui, &paths)
    }

    fn exchange(
        &mut self,
        owner: &mut Owner<'_>,
        client: &UnixStream,
        raw: &str,
        p: Packet,
    ) -> Result<(String, bool)> {
        let revision = owner.head.tape.len();
        let deny = |inst: &Install<'_>| -> Result<(String, bool)> {
            let op = inst.instruction(&json!(["deny", p.id, revision]))?;
            let reply = string(&op[1])?;
            ensure(
                op == json!(["deny", reply])
                    && reply.len() < MAX_FRAME as usize
                    && !reply.contains(['\n', '\r']),
                "invalid refusal",
            )?;
            Ok((reply.to_owned(), false))
        };
        if p.revision != revision
            || p.id < self.minimum
            || p.id > 9007199254740991
            || !p.action.is_object()
            || revision >= 1024
        {
            return deny(&owner.inst);
        }
        owner.current()?;
        let before = &owner.head;
        let mut id = String::new();
        let mut observations = Value::Null;
        let mut receipt = None;
        if p.action == json!({"op":"test"}) {
            if before.passed.is_some() {
                return deny(&owner.inst);
            }
            id = files::nonce()?;
            let ctx = before.context(self.port, self.minimum, raw, &None);
            let Some(data) = trials::execute(owner, ctx, &id)? else {
                return deny(&owner.inst);
            };
            observations = data;
            receipt = Some((id.clone(), (0..before.scope.5).collect(), 0));
        } else if p.action == json!({"op":"stop"}) {
            receipt = before.passed.clone();
        }
        let plan = owner.inst.managed(
            "plan",
            before.context(self.port, self.minimum, raw, &receipt),
        )?;
        if plan.is_null() {
            return deny(&owner.inst);
        }
        let (ident, frames, after): (u64, Vec<Frame>, Vec<Object>) =
            decode(&serde_json::to_vec(&plan)?)?;
        ensure(ident == p.id, "mislabelled proposal")?;
        let next = match before.successor(
            (self.port, self.minimum, raw.into(), receipt),
            frames,
            after,
        ) {
            Ok(next) => next,
            Err(_) => return deny(&owner.inst),
        };
        let page: Page = (
            owner.record.page.clone(),
            self.identity.clone(),
            next,
            observations,
        );
        let bytes = serde_json::to_vec(&page)?;
        if bytes.len() as u64 > MAX_PAGE {
            return deny(&owner.inst);
        }
        let name = sha256_hex(&bytes);
        let view = Selection {
            previous: &owner.record.page,
            next: &name,
            port: self.port,
            connection: &self.identity,
            wire: raw,
            id: &id,
        };
        // Eliminate failed candidates (including false text expectations)
        // before allocating storage. A separate check reads back actual bytes.
        let Some(preview) = certify(&owner.inst, &owner.origin, before, &page, &bytes, &view)?
        else {
            return deny(&owner.inst);
        };
        let reply = commit_page(Proposal {
            owner,
            client,
            connection: self,
            wire: raw,
            id: &id,
            name,
            bytes,
            preview,
        })?;
        self.minimum = p.id + 1;
        Ok((reply, true))
    }
}

impl Owner<'_> {
    pub(super) fn controls(&self) -> Vec<PathBuf> {
        vec![
            self.store.volume.path.join(&self.record.page),
            self.store.volume.path.join("origin"),
            self.store
                .witness
                .path
                .join(register::slot(self.record.seq)),
            self.inst.directory.join("installation.json"),
            self.inst.release.root.join("manifest.json"),
            self.inst.release.root.join("agents-lean"),
            self.store.volume.path.join("write-probe"),
            self.store.witness.path.join("write-probe"),
        ]
    }
}

pub(super) fn send(w: &mut impl Write, raw: &str) -> Result<()> {
    ensure(
        raw.len() < MAX_FRAME as usize && !raw.contains(['\r', '\n']),
        "oversized or multiline reply",
    )?;
    w.write_all(raw.as_bytes())?;
    w.write_all(b"\n")?;
    w.flush()?;
    Ok(())
}

fn announce(
    owner: &Owner<'_>,
    client: &mut UnixStream,
    input: Value,
    expected: Value,
) -> Result<()> {
    let code = owner.inst.instruction(&json!(["announce", input]))?;
    let raw = string(&code[1])?;
    ensure(
        code == json!(["announce", raw]) && decode::<Value>(raw.as_bytes())? == expected,
        "public projection mismatch",
    )?;
    send(client, raw)
}

pub(super) fn serve(owner: &mut Owner<'_>, mut flags: Flags<'_>, initial: Value) -> Result<Value> {
    let role = flags.take("--role")?;
    let path = files::target(Path::new(flags.take("--socket")?))?;
    let timeout = ledger::parse_client_timeout(flags.0.remove("--timeout-secs"))?;
    flags.done()?;
    ensure(
        !owner.head.stopped && matches!(role, "vim" | "sublime" | "adapter"),
        "unavailable client session",
    )?;
    let base = path.parent().ok_or("no socket parent")?;
    for p in [
        &owner.store.volume.path,
        &owner.store.witness.path,
        &owner.inst.directory,
        &owner.inst.release.root,
    ] {
        files::separate(base, p)?;
    }
    let _guard = files::lock(base)?;
    let server = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    server.set_nonblocking(true)?;
    let mut operator = LineReader::new(io::stdin().as_raw_fd());
    send(&mut io::stdout(), r#"{"event":"listening"}"#)?;
    let FrameRead::Line(pid) = operator.next_frame(timeout)? else {
        return Err("missing operator handoff".into());
    };
    let handoff: Vec<u32> = decode(&pid)?;
    let bootstrap = platform::parent()?;
    let (parent, helpers) = match handoff.as_slice() {
        [p] if role != "adapter" => (*p, None),
        [p, app, model] if role == "adapter" && p != app && p != model && app != model => {
            (*p, Some((*app, *model)))
        }
        _ => return Err("invalid role handoff".into()),
    };
    if let Some((app, model)) = helpers {
        let controls = owner.controls();
        let paths = controls.iter().map(PathBuf::as_path).collect::<Vec<_>>();
        owner.inst.bind("codex", app, false, &paths)?;
        owner.inst.bind("runner", model, false, &paths)?;
    }
    ensure(
        matches!(operator.next_frame(timeout)?, FrameRead::Eof),
        "operator channel must close",
    )?;
    let until = Instant::now() + timeout;
    let (mut client, _) = loop {
        match server.accept() {
            Ok(c) => break c,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                platform::child(parent, bootstrap)?;
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(e.into()),
        }
    };
    drop(server);
    std::fs::remove_file(&path)?;
    client.set_write_timeout(Some(timeout))?;
    let peer = peer_identity(client.as_raw_fd())?;
    let mut conn = Connection {
        identity: files::nonce()?,
        port: owner.head.tape.len(),
        minimum: 1,
        pid: peer.pid,
        parent,
        bootstrap,
        helpers,
        role: role.into(),
    };
    conn.bind(owner, &client)?;
    // The operator's write end has closed. Only the return pipe (plus
    // telemetry for Codex) can remain above standard I/O. Inspect the relay
    // before it starts accepting model requests or receives workspace data.
    let control_role = if helpers.is_some() {
        "adapter-control"
    } else {
        "editor-control"
    };
    let mut handles = vec![
        initial,
        platform::check_handles(owner.inst.release, control_role, bootstrap)?,
    ];
    if helpers.is_some() {
        handles.push(platform::check_handles(
            owner.inst.release,
            "relay",
            peer.pid,
        )?);
    }
    let mut reader = LineReader::new(client.as_raw_fd());
    if role != "adapter" {
        let canary = TcpListener::bind(("127.0.0.1", 0))?;
        canary.set_nonblocking(true)?;
        let read = base.join("private-check");
        files::fresh_file(&read, b"private")?;
        let write = base.join("write-check");
        ensure(!write.try_exists()?, "probe exists")?;
        let nonce = files::nonce()?;
        let parent = base
            .to_str()
            .and_then(|v| v.strip_prefix("/private/tmp/l1-peer-"))
            .ok_or("unapproved probe directory")?;
        let port = canary.local_addr()?.port();
        platform::restrict(owner, role, &write)?;
        announce(
            owner,
            &mut client,
            json!(["probe", parent, nonce, port]),
            json!({"event":"challenge","nonce":nonce,"files":[read],"canaries":[write],"other":port}),
        )?;
        let FrameRead::Line(line) = reader.next_frame(timeout)? else {
            return Err("incomplete probe".into());
        };
        ensure(
            decode::<Value>(&line)? == json!({"checked":nonce})
                && !write.try_exists()?
                && canary
                    .accept()
                    .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock),
            "editor isolation failed",
        )?;
    } else {
        platform::restrict(owner, role, &base.join("write-check"))?;
    }
    let keys = owner
        .head
        .objects
        .iter()
        .map(|o| o.key.clone())
        .collect::<Vec<_>>();
    announce(
        owner,
        &mut client,
        json!(["ready", owner.head]),
        json!({"event":"ready","files":keys,"revision":owner.head.tape.len()}),
    )?;
    let mut audit = vec![];
    let mut denied = 0;
    for _ in 0..256 {
        let line = match reader.next_frame(timeout)? {
            FrameRead::Line(line) => line,
            FrameRead::Eof => break,
            FrameRead::Timeout => return Err("client deadline".into()),
        };
        conn.bind(owner, &client)?;
        let raw = std::str::from_utf8(&line)?;
        ensure(!raw.contains(['\n', '\r']), "invalid ingress")?;
        let value: Value = decode(&line)?;
        if value.get("diagnostics").is_some() {
            let key = string(&value["diagnostics"])?;
            let text = string(&value["text"])?;
            ensure(
                role != "adapter"
                    && keys.iter().any(|k| k == key)
                    && value == json!({"diagnostics":key,"text":text}),
                "invalid diagnostics request",
            )?;
            let issues = trials::diagnostics(owner, key, text)?;
            audit.push(json!({"op":"diagnostics","count":issues.len()}));
            announce(
                owner,
                &mut client,
                json!(["diagnostics", issues]),
                json!({"issues":issues}),
            )?;
            continue;
        }
        let packet: Packet = decode(&line)?;
        let (out, ok) = conn.exchange(owner, &client, raw, packet)?;
        if !ok {
            denied += 1;
        }
        audit.push(
            json!({"request":sha256_hex(&line),"reply":sha256_hex(out.as_bytes()),"ok":ok,
            "sequence":owner.record.seq,"revision":owner.head.tape.len()}),
        );
        // No recovery entry point has this channel. A short transmission
        // ends this connection with the committed sequence already consumed.
        conn.bind(owner, &client)?;
        send(&mut client, &out)?;
        if owner.head.stopped {
            break;
        }
    }
    let mut result = owner.summary();
    result["client"] = json!({"role":role,"port":conn.port,"connection":conn.identity,
        "authentication":peer.auth,"bootstrapConfined":true,"ownerConfined":true,
        "toolTrace":owner.inst.launcher.as_ref().ok_or("missing launcher")?.transcript()?,
        "handles":handles,"denied":denied,"events":audit});
    Ok(result)
}

// Separate, non-cloneable tokens prevent a caller from omitting a phase.
// Every failure drops the continuation, including an uncertain CAS return.
struct Proposal<'a, 'r> {
    owner: &'a mut Owner<'r>,
    client: &'a UnixStream,
    connection: &'a Connection,
    wire: &'a str,
    id: &'a str,
    name: String,
    bytes: Vec<u8>,
    preview: String,
}
struct Staged<'a, 'r>(Proposal<'a, 'r>);
struct ReadBack<'a, 'r>(Proposal<'a, 'r>, Vec<u8>, Page);
struct Granted<'a, 'r>(ReadBack<'a, 'r>, String);
struct Selected<'a, 'r>(&'a mut Owner<'r>, String, String);
struct Observed(String);

include!("program.rs");

impl<'a, 'r> Proposal<'a, 'r> {
    fn stage(self) -> Result<Staged<'a, 'r>> {
        ensure(
            self.owner.store.stage(&self.bytes)? == self.name,
            "wrong staged name",
        )?;
        Ok(Staged(self))
    }
}
impl<'a, 'r> Staged<'a, 'r> {
    fn read_back(self) -> Result<ReadBack<'a, 'r>> {
        let proposal = self.0;
        let sealed = proposal.owner.store.page(&proposal.name)?;
        let selected: Page = decode(&sealed)?;
        ensure(proposal.bytes == sealed, "staged selection substituted")?;
        Ok(ReadBack(proposal, sealed, selected))
    }
}
impl<'a, 'r> ReadBack<'a, 'r> {
    fn certify(self) -> Result<Granted<'a, 'r>> {
        let Self(p, bytes, page) = &self;
        let view = Selection {
            previous: &p.owner.record.page,
            next: &p.name,
            port: p.connection.port,
            connection: &p.connection.identity,
            wire: p.wire,
            id: p.id,
        };
        let reply = certify(
            &p.owner.inst,
            &p.owner.origin,
            &p.owner.head,
            page,
            bytes,
            &view,
        )?
        .ok_or("selection refused after readback")?;
        ensure(reply == p.preview, "changed grant")?;
        Ok(Granted(self, reply))
    }
}
impl<'a, 'r> Granted<'a, 'r> {
    fn select(self) -> Result<Selected<'a, 'r>> {
        let Self(ReadBack(p, bytes, page), reply) = self;
        p.connection.bind(p.owner, p.client)?;
        p.owner.current()?;
        p.owner.record = p.owner.store.select(
            Some(&p.owner.record),
            &digest(&p.owner.origin)?,
            &p.name,
            &bytes,
        )?;
        p.owner.head = page.2;
        Ok(Selected(p.owner, p.name, reply))
    }
}
impl Selected<'_, '_> {
    fn observe(self) -> Result<Observed> {
        let Self(owner, head, reply) = self;
        owner.current()?;
        ensure(owner.record.page == head, "unconfirmed witness")?;
        Ok(Observed(reply))
    }
}
impl Observed {
    fn release(self) -> Result<String> {
        ensure(!self.0.is_empty(), "empty reply")?;
        Ok(self.0)
    }
}
