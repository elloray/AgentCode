//! Owner v2 has its own format. No compatibility store, script callback,
//! arbitrary process, URL or native path is reachable via the guest port.
mod channel;
mod history;
mod platform;
mod publication;
mod register;
mod tools;
mod trials;

use super::{Flags, Release, Result, ensure, files, process, schema::*};
use crate::audit::sha256_hex;
use history::{Case, History, Origin, Page, Project};
use platform::Install;
pub(in crate::deployment) use platform::{check_entry, confined_image};
use register::{Record, Register};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const POLICY_FILE: &str = "AGENT-PROTOCOL.md";
const VACANT: &str = "--AgentCode-L1-absent-slot:v1--";
const MAX_PAGE: u64 = 2 * 1024 * 1024;

fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| "expected a string".into())
}

impl Install<'_> {
    fn managed(&self, op: &str, arg: Value) -> Result<Value> {
        let msg = json!([op, arg]);
        match &self.launcher {
            Some(l) => l.kernel(self.release, tools::Tool::Plan, &msg),
            None => process::owner_query(self.release, "--l1-managed", &msg),
        }
    }
    fn instruction(&self, msg: &Value) -> Result<Value> {
        match &self.launcher {
            Some(l) => l.kernel(self.release, tools::Tool::Check, msg),
            None => process::owner_query(self.release, "--l1-owner", msg),
        }
    }
}

struct Owner<'a> {
    inst: Install<'a>,
    store: Register,
    origin: Origin,
    record: Record,
    head: History,
}

impl<'a> Owner<'a> {
    fn initialize(
        inst: Install<'a>,
        store: Register,
        project: Project,
        root: &Path,
    ) -> Result<Self> {
        let (origin, head) = project.import(root, &store, &inst)?;
        origin.check(&head, &store, &inst)?;
        head.verify(&inst)?;
        store.volume.put("origin", &serde_json::to_vec(&origin)?)?;
        let initial: Page = (ZERO.into(), ZERO.into(), head.clone(), Value::Null);
        let bytes = serde_json::to_vec(&initial)?;
        let name = store.stage(&bytes)?;
        let record = store.select(None, &digest(&origin)?, &name, &bytes)?;
        Ok(Self {
            inst,
            store,
            origin,
            record,
            head,
        })
    }

    fn load(
        inst: Install<'a>,
        store: Register,
        expected: &str,
        observe: bool,
        full: bool,
    ) -> Result<Self> {
        ensure(valid_hash(expected), "trusted checkpoint required")?;
        let origin: Origin = decode(&store.volume.read("origin", MAX_PAGE)?)?;
        let lineage = store.records(&digest(&origin)?)?;
        let record = lineage.last().ok_or("no authoritative slot")?.clone();
        ensure(
            record.page == expected || (observe && lineage.iter().any(|r| r.page == expected)),
            "stale or foreign checkpoint",
        )?;
        let mut last: Option<History> = None;
        let mut live = String::new();
        let mut opened = std::collections::BTreeSet::new();
        let mut port = 0usize;
        for r in &lineage {
            let bytes = store.page(&r.page)?;
            let page: Page = decode(&bytes)?;
            ensure(
                page.0 == r.previous
                    && page.2.entries.len() == r.seq
                    && serde_json::to_vec(&page)? == bytes,
                "invalid page or predecessor",
            )?;
            origin.check(&page.2, &store, &inst)?;
            if let Some(before) = last.as_ref() {
                if page.1 != live {
                    ensure(
                        valid_hash(&page.1) && page.1 != ZERO && opened.insert(page.1.clone()),
                        "reused physical connection",
                    )?;
                    live = page.1.clone();
                    port = before.tape.len();
                }
                let e = page.2.entries.last().ok_or("missing ingress")?;
                let prefix = page.2.entries.get(..before.entries.len());
                ensure(
                    e.0 == port
                        && prefix == Some(&before.entries)
                        && page.2.tape.starts_with(&before.tape)
                        && page.2.tape.len() > before.tape.len(),
                    "disconnected prefix",
                )?;
                if full {
                    let id = if page.3.is_null() {
                        ""
                    } else {
                        string(&page.3[0][6])?
                    };
                    let view = Selection {
                        previous: &r.previous,
                        next: &r.page,
                        port,
                        connection: &live,
                        wire: &e.2,
                        id,
                    };
                    let reply = certify(&inst, &origin, before, &page, &bytes, &view)?;
                    ensure(reply.is_some(), "audit of selected action failed")?;
                }
            } else {
                ensure(
                    page.1 == ZERO
                        && page.3.is_null()
                        && page.2.tape.is_empty()
                        && page.2.objects == page.2.scope.0.files,
                    "invalid genesis",
                )?;
            }
            last = Some(page.2);
        }
        let head = last.ok_or("no committed history")?;
        head.verify(&inst)?;
        let owner = Self {
            inst,
            store,
            origin,
            record,
            head,
        };
        owner.current()?;
        Ok(owner)
    }

    fn claim(&self) -> Result<Option<String>> {
        let w = &self.store.witness;
        if !w.names()?.iter().any(|key| key == "publication") {
            return Ok(None);
        }
        let (token, head, at): (String, String, u64) = decode(&w.read("publication", 1024)?)?;
        ensure(
            self.head.stopped && self.record.page == head && valid_hash(&token) && at > 0,
            "unbound publication claim",
        )?;
        Ok(Some(token))
    }

    fn current(&self) -> Result<()> {
        self.claim()?;
        ensure(
            self.store.volume.read("origin", MAX_PAGE)? == serde_json::to_vec(&self.origin)?
                && self.store.records(&digest(&self.origin)?)?.last() == Some(&self.record),
            "owner or witness changed",
        )?;
        let selected: Page = decode(&self.store.page(&self.record.page)?)?;
        ensure(
            serde_json::to_vec(&selected.2)? == serde_json::to_vec(&self.head)?,
            "visible page changed",
        )
    }

    fn summary(&self) -> Value {
        json!({"schema":"agentcode/l1-owner/1","domain":self.inst.domain,
            "differentDevice":self.origin.volume.0!=self.origin.witness.0,
            "build":self.inst.release.pin,"install":self.inst.pin,"deployment":self.inst.deploy,
            "head":self.record.page,"sequence":self.record.seq,"revision":self.head.tape.len(),
            "spent":self.head.spent,"stopped":self.head.stopped,"tested":self.head.passed.is_some(),
            "objects":self.head.objects.len()})
    }

    fn export(&self, dest: &Path) -> Result<()> {
        ensure(
            self.head.stopped && self.head.passed.is_some(),
            "unsealed export",
        )?;
        for p in [
            &self.store.volume.path,
            &self.store.witness.path,
            &self.inst.directory,
            &self.inst.release.root,
        ] {
            files::separate(dest, p)?;
        }
        let files: Vec<_> = self
            .head
            .objects
            .iter()
            .filter(|o| o.text != VACANT)
            .cloned()
            .collect();
        files::materialize(dest, &files)?;
        ensure(
            files::observe(dest, &files)? == files,
            "export readback failure",
        )
    }
}

struct Selection<'a> {
    previous: &'a str,
    next: &'a str,
    port: usize,
    connection: &'a str,
    wire: &'a str,
    id: &'a str,
}

// The only native interpreter for a select instruction. The frame suffix
// comes from the just sealed page. The wire, endpoint, expected parent and
// test challenge are obtained independently of the untrusted planner.
fn certify(
    inst: &Install<'_>,
    origin: &Origin,
    before: &History,
    page: &Page,
    bytes: &[u8],
    view: &Selection<'_>,
) -> Result<Option<String>> {
    let next = &page.2;
    let suffix = next.tape.get(before.tape.len()..).ok_or("missing suffix")?;
    let e = next.entries.last().ok_or("empty successor")?;
    let offer = json!([
        next.scope.0.epoch,
        before.entries.len(),
        e.2,
        suffix,
        next.objects,
        next.spent,
        next.stopped
    ]);
    let literal = std::str::from_utf8(bytes)?;
    let op = inst.instruction(&json!([
        "select",
        [
            before,
            view.port,
            view.connection,
            view.wire,
            offer,
            view.previous,
            view.next,
            literal,
            origin.suite,
            view.id
        ]
    ]))?;
    if op.is_null() {
        return Ok(None);
    }
    let raw = string(&op[5])?;
    ensure(
        op == json!([
            "select",
            view.previous,
            before.entries.len() + 1,
            view.next,
            literal,
            raw
        ]) && page.0 == view.previous
            && page.1 == view.connection
            && serde_json::to_vec(page)? == bytes
            && sha256_hex(bytes) == view.next
            && raw.len() < MAX_FRAME as usize
            && !raw.contains(['\n', '\r']),
        "instruction and staged bytes differ",
    )?;
    Ok(Some(raw.to_owned()))
}

pub(super) fn command(release: &Release, op: &str, mut flags: Flags<'_>) -> Result<()> {
    let interactive = op == "owner-serve";
    let handles = platform::check_handles(
        release,
        if interactive { "serve" } else { "owner" },
        std::process::id(),
    )?;
    let inst = Install::load(release, &mut flags)?;
    if op == "owner-tools" {
        flags.done()?;
        return tools::listen(&inst);
    }
    let init = op == "owner-init";
    let resolve = if init { files::target } else { files::existing };
    let volume = resolve(Path::new(flags.take("--volume")?))?;
    let witness = resolve(Path::new(flags.take("--witness")?))?;
    files::separate(&volume, &witness)?;
    for p in [&volume, &witness] {
        files::separate(p, &inst.directory)?;
        files::separate(p, &release.root)?;
    }
    if inst.domain == "split-volume" {
        use std::os::unix::fs::MetadataExt;
        let device = |p: &Path| -> Result<u64> {
            Ok(if init {
                p.parent().ok_or("missing parent")?
            } else {
                p
            }
            .metadata()?
            .dev())
        };
        ensure(
            device(&volume)? != device(&witness)?,
            "second volume required",
        )?;
    }
    let mut result = if init {
        let root = files::existing(Path::new(flags.take("--workspace")?))?;
        let spec = flags.file("--config", "json")?;
        flags.done()?;
        for p in [&volume, &witness] {
            files::separate(p, &root)?;
        }
        let project = decode(&files::read(&spec, MAX_FRAME)?)?;
        files::create_dir(&volume)?;
        files::create_dir(&witness)?;
        Owner::initialize(inst, Register::bind(volume, witness)?, project, &root)?.summary()
    } else {
        let expected = flags.take("--expect-head")?;
        let observe = op == "owner-recover";
        let full = op != "owner-status";
        let mut owner = Owner::load(
            inst,
            Register::bind(volume, witness)?,
            expected,
            observe,
            full,
        )?;
        match op {
            "owner-serve" => channel::serve(&mut owner, flags, handles)?,
            "owner-prepare" | "owner-publish" | "owner-reconcile" => {
                publication::operate(&owner, op, flags)?
            }
            "owner-status" | "owner-audit" | "owner-recover" | "owner-export" | "owner-attest" => {
                let dest = if op == "owner-export" {
                    Some(files::target(Path::new(flags.take("--dest")?))?)
                } else {
                    None
                };
                flags.done()?;
                if let Some(dest) = dest {
                    owner.export(&dest)?;
                }
                let mut summary = owner.summary();
                if op == "owner-attest" {
                    summary["attestation"] = owner.inst.manifest.clone();
                    summary["witness"] =
                        json!({"origin":digest(&owner.origin)?,"slot":digest(&owner.record)?});
                }
                summary["consumedApproval"] = json!(owner.claim()?);
                summary["replayed"] = json!(full);
                summary["advanced"] = json!(expected != owner.record.page);
                summary
            }
            _ => return Err("unknown owner operation".into()),
        }
    };
    result["operation"] = json!(op);
    println!("{result}");
    Ok(())
}
